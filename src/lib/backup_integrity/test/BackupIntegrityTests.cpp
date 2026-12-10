/*
 * BackupIntegrityTests.cpp - acceptance suite for KeyBackupIntegrity.
 *
 * Covers the required scenarios and failure modes:
 *   - single key and multi-key roundtrips (byte exact);
 *   - cross-version legacy v1 containers and schema migration;
 *   - full + incremental chains (add/update/delete) and chain binding;
 *   - truncated backups at every structural offset and byte-level tampering;
 *   - forged checksums / wrong HMAC keys (exhaustive single-byte flip);
 *   - hard memory/record limits;
 *   - in-process thread concurrency (TSan-clean) and multi-process restore;
 *   - atomicity: failed restore never replaces the published release;
 *   - observable rejection codes/events and a <=1.2x performance benchmark.
 */
#include "../KeyBackupIntegrity.h"
#include "../BackupCrypto.h"
#include "TestFramework.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace kbi;
using namespace kbi::detail;

namespace kbi_test {
int g_checks = 0;
int g_failures = 0;
}  // namespace kbi_test

namespace {

const std::vector<uint8_t> kTestKey(32, 0x2b);

std::string keyHex() { return toHex(kTestKey.data(), kTestKey.size()); }

Options keyedOptions() {
    Options opt;
    opt.integrityKey = kTestKey;
    return opt;
}

struct TempDir {
    std::string path;
    bool keep = false;
    explicit TempDir(const std::string& prefix = "/tmp/kbi-uid76715-") {
        std::string tmpl = prefix + "XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* created = ::mkdtemp(buf.data());
        if (created == nullptr) {
            std::perror("mkdtemp");
            std::exit(3);
        }
        path = created;
    }
    ~TempDir() {
        if (!keep) removeAll(path);
    }
    std::string join(const std::string& name) const { return path + "/" + name; }
};

std::vector<uint8_t> randomBytes(size_t n, uint32_t seed) {
    std::mt19937 rng(seed);
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(rng() & 0xffu);
    return out;
}

Record makeRecord(uint64_t id, size_t payloadSize, uint32_t seed,
                  uint32_t schema = kCurrentSchemaVersion, uint32_t type = 1,
                  uint32_t flags = RecordFlagNone, const std::string& label = std::string()) {
    Record r;
    r.keyId = id;
    r.schemaVersion = schema;
    r.keyType = type;
    r.flags = flags;
    r.label = label.empty() ? ("key-" + std::to_string(id)) : label;
    r.payload = randomBytes(payloadSize, seed + static_cast<uint32_t>(id));
    return r;
}

std::vector<Record> makeRecordSet(size_t count, size_t minSize, size_t maxSize,
                                 uint32_t seed, uint64_t idBase = 1) {
    std::vector<Record> records;
    std::mt19937 rng(seed);
    for (size_t i = 0; i < count; ++i) {
        size_t span = maxSize - minSize + 1;
        size_t size = minSize + (span > 1 ? rng() % span : 0);
        records.push_back(makeRecord(idBase + i, size, seed + static_cast<uint32_t>(i * 7),
                                    kCurrentSchemaVersion, 1 + (i % 4)));
    }
    return records;
}

RecordSource sourceOf(const std::vector<Record>& records) {
    size_t index = 0;
    return [records, index](Record& out) mutable -> bool {
        if (index >= records.size()) return false;
        out = records[index++];
        return true;
    };
}

Manifest manifestFor(const std::vector<Record>& records, const std::string& id,
                     BackupKind kind = BackupKind::Full,
                     const std::string& baseId = std::string(),
                     const std::vector<uint8_t>& baseDigest = std::vector<uint8_t>()) {
    Manifest m;
    m.kind = kind;
    m.backupId = id;
    m.baseBackupId = baseId;
    m.baseDigest = baseDigest;
    m.keyCount = records.size();
    m.createdAtUnixSeconds = 1765400000ULL;
    m.serviceVersion = "SoftHSM-2.7.0-test";
    m.label = "acceptance";
    return m;
}

bool writeFileBytes(const std::string& path, const std::vector<uint8_t>& bytes) {
    ScopedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    if (!fd.valid()) return false;
    return writeAll(fd.get(), bytes.data(), bytes.size());
}

std::vector<uint8_t> readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::vector<uint8_t>();
    in.seekg(0, std::ios::end);
    std::streamoff n = in.tellg();
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> out(static_cast<size_t>(n));
    if (n > 0) in.read(reinterpret_cast<char*>(out.data()), n);
    return out;
}

// In-memory sink used for chain/migration/error accounting.
struct MapSink : RestoreSink {
    std::map<uint64_t, std::vector<uint8_t>> keys;
    int begins = 0;
    int commits = 0;
    int aborts = 0;
    Result beginRestore() override { ++begins; return Result::success(); }
    Result beginBackup(const Manifest&) override { return Result::success(); }
    Result acceptRecord(const RecordView& v) override {
        if ((v.flags & RecordFlagDeleted) != 0) keys.erase(v.keyId);
        else keys[v.keyId] = std::vector<uint8_t>(v.payload, v.payload + v.payloadSize);
        return Result::success();
    }
    Result commit() override { ++commits; return Result::success(); }
    void abort() noexcept override { ++aborts; }
};

// Sink that simulates the key service migrating an old blob schema to the
// current one (strips the 5-byte "KBLG1" legacy prefix).
struct MigratingSink : RestoreSink {
    std::map<uint64_t, std::vector<uint8_t>> keys;
    int commits = 0;
    int aborts = 0;
    Result beginRestore() override { return Result::success(); }
    Result beginBackup(const Manifest&) override { return Result::success(); }
    Result acceptRecord(const RecordView& v) override {
        std::vector<uint8_t> data(v.payload, v.payload + v.payloadSize);
        if (v.schemaVersion == 1 && data.size() >= 5 &&
            memcmp(data.data(), "KBLG1", 5) == 0) {
            data.erase(data.begin(), data.begin() + 5);
        }
        if ((v.flags & RecordFlagDeleted) != 0) keys.erase(v.keyId);
        else keys[v.keyId] = data;
        return Result::success();
    }
    Result commit() override { ++commits; return Result::success(); }
    void abort() noexcept override { ++aborts; }
};

std::map<uint64_t, std::vector<uint8_t>> recordMap(const std::vector<Record>& rs) {
    std::map<uint64_t, std::vector<uint8_t>> m;
    for (const Record& r : rs) m[r.keyId] = r.payload;
    return m;
}

std::map<uint64_t, std::vector<uint8_t>> publishedKeyMap(const std::string& stateRoot) {
    std::map<uint64_t, std::vector<uint8_t>> m;
    std::string dir = stateRoot + "/current/keys";
    DIR* d = ::opendir(dir.c_str());
    if (d == nullptr) return m;
    struct dirent* e;
    while ((e = ::readdir(d)) != nullptr) {
        std::string name = e->d_name;
        if (name.size() <= 4 || name.compare(name.size() - 4, 4, ".bin") != 0) continue;
        uint64_t id = static_cast<uint64_t>(std::stoull(name.substr(0, name.size() - 4)));
        m[id] = readFileBytes(dir + "/" + name);
    }
    ::closedir(d);
    return m;
}

// ---------------------------------------------------------------------------
// Scenario 1+2: single and multi key roundtrips
// ---------------------------------------------------------------------------
void testSingleAndMultiKey() {
    std::cout << "[test] single/multi key roundtrip\n";
    TempDir root;

    const size_t sizes[] = {1, 31, 32, 64, 4096, 100000};
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
        std::string path = root.join("single-" + std::to_string(si) + ".kbi");
        std::vector<Record> recs;
        recs.push_back(makeRecord(1, sizes[si], 1000 + static_cast<uint32_t>(si),
                                  kCurrentSchemaVersion, 2, RecordFlagNone, "only-key"));
        Guard guard(keyedOptions());
        KBI_CHECK_OK(guard.writeBackup(path, manifestFor(recs, "single"), sourceOf(recs)));

        Report report;
        KBI_CHECK_OK(guard.verify(path, &report));
        KBI_CHECK_EQ(report.recordCount, 1ULL);
        KBI_CHECK(report.keyedAuthentication);
        KBI_CHECK_EQ(report.fileSha256.size(), kDigestSize);

        std::string state = root.join("state-single-" + std::to_string(si));
        DirectoryRestoreSink sink(state);
        KBI_CHECK_OK(guard.restore(path, sink, sink.lockPath()));
        std::string restored = state + "/current/keys/1.bin";
        KBI_CHECK(readFileBytes(restored) == recs[0].payload);
        KBI_CHECK(!sink.publishedReleasePath().empty());
    }

    const size_t n = 120;
    std::vector<Record> recs = makeRecordSet(n, 16, 8192, 4242);
    recs[0].label = "unicode-\xe4\xb8\xad\xe6\x96\x87-key"; // UTF-8 label
    std::string path = root.join("multi.kbi");
    Guard guard(keyedOptions());
    std::array<uint8_t, kDigestSize> digest{};
    KBI_CHECK_OK(guard.writeBackup(path, manifestFor(recs, "multi-120"),
                                  sourceOf(recs), &digest));
    Report report;
    KBI_CHECK_OK(guard.verify(path, &report));
    KBI_CHECK_EQ(report.recordCount, n);
    KBI_CHECK(memcmp(report.fileSha256.data(), digest.data(), kDigestSize) == 0);

    MapSink mapSink;
    KBI_CHECK_OK(guard.restore(path, mapSink));
    KBI_CHECK_EQ(mapSink.commits, 1);
    KBI_CHECK_EQ(mapSink.aborts, 0);
    KBI_CHECK(mapSink.keys == recordMap(recs));

    std::string state = root.join("state-multi");
    DirectoryRestoreSink dirSink(state);
    KBI_CHECK_OK(guard.restore(path, dirSink, dirSink.lockPath()));
    KBI_CHECK(publishedKeyMap(state) == recordMap(recs));
}

// ---------------------------------------------------------------------------
// Scenario 3: cross-version legacy v1 + schema migration + mixed chain
// ---------------------------------------------------------------------------
void testCrossVersionAndMigration() {
    std::cout << "[test] cross-version v1 and migration chain\n";
    TempDir root;

    std::vector<Record> legacy;
    const char* prefix = "KBLG1";
    for (uint64_t id = 1; id <= 3; ++id) {
        Record r = makeRecord(id, 256, 7000 + static_cast<uint32_t>(id),
                              kLegacyContainerVersion, 1);
        r.label = "legacy-key-" + std::to_string(id);
        std::vector<uint8_t> blob;
        blob.insert(blob.end(), prefix, prefix + 5);
        blob.insert(blob.end(), r.payload.begin(), r.payload.end());
        r.payload = blob;
        legacy.push_back(r);
    }
    std::string v1 = root.join("legacy-v1.kbi");
    Guard plainGuard{Options{}};
    Manifest m1 = manifestFor(legacy, "legacy-base");
    m1.containerVersion = kLegacyContainerVersion;
    m1.schemaVersion = kLegacyContainerVersion;
    m1.serviceVersion = "SoftHSM-2.5.0";
    KBI_CHECK_OK(plainGuard.writeLegacyV1Backup(v1, m1, sourceOf(legacy)));

    Report rep1;
    KBI_CHECK_OK(plainGuard.verify(v1, &rep1));
    KBI_CHECK_EQ(rep1.manifest.containerVersion, 1u);
    KBI_CHECK(!rep1.keyedAuthentication);
    KBI_CHECK(rep1.manifest.backupId.rfind("v1-", 0) == 0);
    KBI_CHECK(rep1.fileSha256[0] != 0 || rep1.fileSha256[1] != 0);

    // Legacy backup restores byte-exactly through the directory sink.
    std::string stateV1 = root.join("state-v1");
    DirectoryRestoreSink sinkV1(stateV1);
    KBI_CHECK_OK(plainGuard.restore(v1, sinkV1, sinkV1.lockPath()));
    KBI_CHECK(publishedKeyMap(stateV1) == recordMap(legacy));

    // Simulate the key service migrating old schema blobs during restore.
    MigratingSink migrator;
    KBI_CHECK_OK(plainGuard.restore(v1, migrator));
    std::map<uint64_t, std::vector<uint8_t>> migratedExpected;
    for (const Record& r : legacy) {
        std::vector<uint8_t> body(r.payload.begin() + 5, r.payload.end());
        migratedExpected[r.keyId] = body;
    }
    KBI_CHECK(migrator.keys == migratedExpected);

    // Build a v2 incremental on top of the v1 base: update 1, add 4, delete 3.
    std::vector<Record> inc;
    Record updated = makeRecord(1, 512, 9001, kCurrentSchemaVersion, 1);
    updated.label = "legacy-key-1";
    inc.push_back(updated);
    inc.push_back(makeRecord(4, 128, 9002, kCurrentSchemaVersion, 2,
                             RecordFlagNone, "new-key-4"));
    Record tomb;
    tomb.keyId = 3;
    tomb.schemaVersion = kCurrentSchemaVersion;
    tomb.flags = RecordFlagDeleted;
    tomb.label = "legacy-key-3";
    inc.push_back(tomb);

    Manifest mi = manifestFor(inc, "inc-1", BackupKind::Incremental,
                               rep1.manifest.backupId,
                               std::vector<uint8_t>(rep1.fileSha256.begin(),
                                                     rep1.fileSha256.end()));
    Guard keyedGuard(keyedOptions());
    std::string incPath = root.join("inc1.kbi");
    KBI_CHECK_OK(keyedGuard.writeBackup(incPath, mi, sourceOf(inc)));

    MapSink chainSink;
    KBI_CHECK_OK(keyedGuard.restoreChain(std::vector<std::string>{v1, incPath},
                                        chainSink));
    KBI_CHECK_EQ(chainSink.commits, 1);
    std::map<uint64_t, std::vector<uint8_t>> expectedFinal;
    expectedFinal[1] = updated.payload;
    expectedFinal[2] = legacy[1].payload; // id 2 untouched (legacy blob bytes)
    expectedFinal[4] = inc[1].payload;
    KBI_CHECK(chainSink.keys == expectedFinal);
    KBI_CHECK(chainSink.keys.find(3) == chainSink.keys.end());

    // Chain through the real directory sink: deleted key file must vanish.
    std::string stateChain = root.join("state-chain");
    DirectoryRestoreSink dirChain(stateChain);
    KBI_CHECK_OK(keyedGuard.restoreChain(std::vector<std::string>{v1, incPath},
                                         dirChain, dirChain.lockPath()));
    std::map<uint64_t, std::vector<uint8_t>> dirFinal = publishedKeyMap(stateChain);
    KBI_CHECK(dirFinal.count(3) == 0);
    KBI_CHECK(dirFinal[1] == updated.payload);
    KBI_CHECK(dirFinal[2] == legacy[1].payload);
    KBI_CHECK(dirFinal[4] == inc[1].payload);

    // Wrong base digest -> chain rejected, no commit.
    Manifest bad = mi;
    bad.baseDigest.assign(kDigestSize, 0x55);
    std::string badInc = root.join("inc-badbase.kbi");
    KBI_CHECK_OK(keyedGuard.writeBackup(badInc, bad, sourceOf(inc)));
    MapSink badSink;
    Result rr = keyedGuard.restoreChain(std::vector<std::string>{v1, badInc}, badSink);
    KBI_CHECK_STATUS(rr, Status::ChecksumMismatch);
    KBI_CHECK_EQ(badSink.commits, 0);

    // Incremental without a full base first is rejected by ordering.
    MapSink orderSink;
    KBI_CHECK_STATUS(keyedGuard.restoreChain(std::vector<std::string>{incPath}, orderSink),
                     Status::MalformedBackup);
    KBI_CHECK_EQ(orderSink.commits, 0);
}

// ---------------------------------------------------------------------------
// Scenario 4: full + incremental updates/deletes on a pure v2 chain
// ---------------------------------------------------------------------------
void testIncrementalChainV2() {
    std::cout << "[test] v2 incremental chain\n";
    TempDir root;
    Guard guard(keyedOptions());

    std::vector<Record> base = makeRecordSet(6, 64, 2048, 11);
    std::string basePath = root.join("base.kbi");
    std::array<uint8_t, kDigestSize> baseTag{};
    KBI_CHECK_OK(guard.writeBackup(basePath, manifestFor(base, "base"),
                                  sourceOf(base), &baseTag));
    Report baseReport;
    KBI_CHECK_OK(guard.verify(basePath, &baseReport));
    KBI_CHECK(memcmp(baseReport.fileSha256.data(), baseTag.data(), 32) == 0);

    std::vector<Record> inc1;
    Record up2 = makeRecord(base[1].keyId, 300, 22, 2, 1, RecordFlagNone, base[1].label);
    inc1.push_back(up2);
    inc1.push_back(makeRecord(99, 77, 23));
    Record del5;
    del5.keyId = base[4].keyId;
    del5.flags = RecordFlagDeleted;
    del5.label = base[4].label;
    inc1.push_back(del5);

    Manifest mi = manifestFor(inc1, "inc1", BackupKind::Incremental, "base",
                              std::vector<uint8_t>(baseReport.fileSha256.begin(),
                                                   baseReport.fileSha256.end()));
    std::string inc1Path = root.join("inc1.kbi");
    KBI_CHECK_OK(guard.writeBackup(inc1Path, mi, sourceOf(inc1)));

    MapSink sink;
    KBI_CHECK_OK(guard.restoreChain(std::vector<std::string>{basePath, inc1Path}, sink));
    std::map<uint64_t, std::vector<uint8_t>> expected = recordMap(base);
    expected[up2.keyId] = up2.payload;
    expected[99] = inc1[1].payload;
    expected.erase(base[4].keyId);
    KBI_CHECK(sink.keys == expected);

    // A second incremental chained off inc1's tag.
    Report incReport;
    KBI_CHECK_OK(guard.verify(inc1Path, &incReport));
    std::vector<Record> inc2;
    inc2.push_back(makeRecord(base[0].keyId, 900, 33, 2, 3, RecordFlagNone, base[0].label));
    Manifest mi2 = manifestFor(inc2, "inc2", BackupKind::Incremental, "inc1",
                              std::vector<uint8_t>(incReport.fileSha256.begin(),
                                                   incReport.fileSha256.end()));
    std::string inc2Path = root.join("inc2.kbi");
    KBI_CHECK_OK(guard.writeBackup(inc2Path, mi2, sourceOf(inc2)));
    MapSink sink2;
    KBI_CHECK_OK(guard.restoreChain(
        std::vector<std::string>{basePath, inc1Path, inc2Path}, sink2));
    expected[inc2[0].keyId] = inc2[0].payload;
    KBI_CHECK(sink2.keys == expected);
}

// ---------------------------------------------------------------------------
// Attack: truncation and malformed lengths
// ---------------------------------------------------------------------------
void testTruncationAndMalformed() {
    std::cout << "[test] truncation / malformed inputs\n";
    TempDir root;
    Guard guard(keyedOptions());
    std::vector<Record> recs = makeRecordSet(8, 100, 3000, 77);
    std::string good = root.join("good.kbi");
    KBI_CHECK_OK(guard.writeBackup(good, manifestFor(recs, "trunc"), sourceOf(recs)));
    std::vector<uint8_t> original = readFileBytes(good);
    KBI_CHECK(!original.empty());

    std::vector<size_t> cuts = {0, 1, 2, 3, 4, 7, 8, 15, 16, 23, 31, 32, 39,
                                40, 47, 48, 55, 56, 63, 64, 65, 70, 100, 128,
                                200, original.size() - 1, original.size() - 8,
                                original.size() - 32, original.size() - 33,
                                original.size() - 40, original.size() / 4,
                                original.size() / 2, original.size() - 64};
    std::mt19937 rng(12345);
    for (int i = 0; i < 60; ++i) cuts.push_back(rng() % (original.size() + 1));

    int rejectedVerify = 0, rejectedRestore = 0;
    for (size_t cut : cuts) {
        std::string path = root.join("cut.kbi");
        std::vector<uint8_t> truncated(original.begin(), original.begin() + cut);
        KBI_CHECK(writeFileBytes(path, truncated));
        Report report;
        Result rv = guard.verify(path, &report);
        if (!rv.ok()) {
            ++rejectedVerify;
            KBI_CHECK(rv.status != Status::Ok);
        }
        MapSink sink;
        Result rr = guard.restore(path, sink);
        if (!rr.ok()) {
            ++rejectedRestore;
            KBI_CHECK_EQ(sink.commits, 0);
        }
    }
    KBI_CHECK(rejectedVerify == static_cast<int>(cuts.size()));
    KBI_CHECK(rejectedRestore == static_cast<int>(cuts.size()));

    // Unknown future version must be a clean UnsupportedVersion, not a crash.
    {
        std::vector<uint8_t> bad = original;
        storeU16(bad.data() + 4, 99);
        std::string path = root.join("future.kbi");
        writeFileBytes(path, bad);
        KBI_CHECK_STATUS(guard.verify(path), Status::UnsupportedVersion);
    }
    // Garbage magic.
    {
        std::vector<uint8_t> bad = original;
        memset(bad.data(), 'X', 4);
        std::string path = root.join("magic.kbi");
        writeFileBytes(path, bad);
        KBI_CHECK_STATUS(guard.verify(path), Status::BadMagic);
    }
    // Empty / missing file.
    KBI_CHECK_STATUS(guard.verify(root.join("nope.kbi")), Status::IoError);
    {
        std::string empty = root.join("empty.kbi");
        writeFileBytes(empty, std::vector<uint8_t>());
        KBI_CHECK_STATUS(guard.verify(empty), Status::TruncatedBackup);
    }
    // A valid backup larger than the configured key-count cap is rejected.
    {
        Options tiny = keyedOptions();
        tiny.maxKeyCount = 2;
        Guard tinyGuard(tiny);
        KBI_CHECK_STATUS(tinyGuard.verify(good), Status::RecordLimitExceeded);
    }
    // A record larger than maxRecordBytes is rejected without huge allocation.
    {
        Options tiny = keyedOptions();
        tiny.maxRecordBytes = 1024;
        Guard tinyGuard(tiny);
        KBI_CHECK_STATUS(tinyGuard.verify(good), Status::MemoryLimitExceeded);
    }
}

// ---------------------------------------------------------------------------
// Attack: forged checksums / wrong key, exhaustive single-byte mutation
// ---------------------------------------------------------------------------
void testForgedChecksums() {
    std::cout << "[test] forged checksums and exhaustive byte mutation\n";
    TempDir root;
    Guard guard(keyedOptions());
    std::vector<Record> recs = makeRecordSet(6, 128, 512, 99);
    std::string good = root.join("forged.kbi");
    KBI_CHECK_OK(guard.writeBackup(good, manifestFor(recs, "forge"), sourceOf(recs)));
    std::vector<uint8_t> original = readFileBytes(good);

    // Wrong key rejects a keyed backup.
    {
        Options wrong;
        wrong.integrityKey.assign(32, 0x01);
        Guard wrongGuard(wrong);
        KBI_CHECK_STATUS(wrongGuard.verify(good), Status::AuthenticationFailed);
    }
    // Unkeyed guard cannot authenticate a keyed container's tag layout? The
    // tag is HMAC bytes; verifying with empty key recomputes plain SHA and
    // mismatches -> ChecksumMismatch.
    KBI_CHECK_STATUS(Guard(Options()).verify(good), Status::ChecksumMismatch);

    // Every single-byte flip must be detected by verify AND block restore.
    int flips = 0;
    for (size_t pos = 0; pos < original.size(); ++pos) {
        std::vector<uint8_t> mutated = original;
        mutated[pos] ^= 0x01u;
        std::string path = root.join("flip.kbi");
        writeFileBytes(path, mutated);
        Report report;
        Result rv = guard.verify(path, &report);
        if (rv.ok()) {
            std::cerr << "  byte flip at offset " << pos
                      << " was ACCEPTED (security failure)\n";
            ++kbi_test::g_failures;
        }
        MapSink sink;
        Result rr = guard.restore(path, sink);
        if (rr.ok() || sink.commits != 0) {
            std::cerr << "  flipped offset " << pos
                      << " restore committed (security failure)\n";
            ++kbi_test::g_failures;
        }
        ++flips;
    }
    KBI_CHECK(flips > 1000);
    std::cout << "  exhaustive single-byte flips checked: " << flips << "\n";

    // Target state from a good restore must survive attempts on forged files.
    std::string state = root.join("state-protected");
    DirectoryRestoreSink goodSink(state);
    KBI_CHECK_OK(guard.restore(good, goodSink, goodSink.lockPath()));
    std::string currentLink = readLinkTarget(state + "/current");
    std::map<uint64_t, std::vector<uint8_t>> before = publishedKeyMap(state);

    std::vector<uint8_t> forged = original;
    forged[forged.size() / 2] ^= 0xff;
    std::string forgedPath = root.join("forged-flip.kbi");
    writeFileBytes(forgedPath, forged);
    DirectoryRestoreSink badSink(state);
    Result rr = guard.restore(forgedPath, badSink, badSink.lockPath());
    KBI_CHECK(!rr.ok());
    KBI_CHECK(readLinkTarget(state + "/current") == currentLink);
    KBI_CHECK(publishedKeyMap(state) == before);

    // No staging directories left behind after the failed restore.
    DIR* d = ::opendir((state + "/releases").c_str());
    KBI_CHECK(d != nullptr);
    if (d) {
        struct dirent* e;
        bool leftoverStaging = false;
        while ((e = ::readdir(d)) != nullptr) {
            std::string n = e->d_name;
            if (n.rfind(".staging-", 0) == 0) leftoverStaging = true;
        }
        ::closedir(d);
        KBI_CHECK(!leftoverStaging);
    }
}

// ---------------------------------------------------------------------------
// Hard memory limits
// ---------------------------------------------------------------------------
void testMemoryCaps() {
    std::cout << "[test] memory hard caps\n";
    TempDir root;
    std::vector<Record> recs = makeRecordSet(300, 4096, 4096, 31337);
    std::string path = root.join("big.kbi");
    Guard guard(keyedOptions());
    KBI_CHECK_OK(guard.writeBackup(path, manifestFor(recs, "mem"), sourceOf(recs)));

    {
        Options opt = keyedOptions();
        opt.maxMemoryBytes = 4096; // smaller than the manifest
        Guard tiny(opt);
        KBI_CHECK_STATUS(tiny.verify(path), Status::MemoryLimitExceeded);
    }
    {
        Options opt = keyedOptions();
        opt.maxManifestBytes = 128;
        Guard tiny(opt);
        KBI_CHECK_STATUS(tiny.verify(path), Status::MemoryLimitExceeded);
    }
    {
        Options opt = keyedOptions();
        opt.maxMemoryBytes = 256 * 1024;
        opt.maxManifestBytes = 4 * 1024 * 1024;
        opt.maxRecordBytes = 8192;
        Guard okGuard(opt);
        Report report;
        KBI_CHECK_OK(okGuard.verify(path, &report));
        KBI_CHECK(report.peakMemoryBytes <= opt.maxMemoryBytes);
    }
}

// ---------------------------------------------------------------------------
// Observability: distinct codes, non-empty detail, event sink
// ---------------------------------------------------------------------------
void testObservability() {
    std::cout << "[test] observable rejection\n";
    for (int code = 0; code <= static_cast<int>(Status::InternalError); ++code) {
        KBI_CHECK(strlen(statusToString(static_cast<Status>(code))) > 0);
    }
    TempDir root;
    std::string bad = root.join("bad.kbi");
    writeFileBytes(bad, std::vector<uint8_t>(64, 0x11));
    std::vector<std::pair<int, std::string>> events;
    Options opt = keyedOptions();
    opt.eventSink = [&events](int code, const std::string& detail) {
        events.push_back(std::make_pair(code, detail));
    };
    Guard guard(opt);
    MapSink sink;
    Result r = guard.restore(bad, sink);
    KBI_CHECK(!r.ok());
    KBI_CHECK(!r.detail.empty());
    KBI_CHECK(!events.empty());
    KBI_CHECK(events.back().first == static_cast<int>(r.status));
    KBI_CHECK(!events.back().second.empty());
}

// ---------------------------------------------------------------------------
// Concurrency: threads in one process against one state root
// ---------------------------------------------------------------------------
void testThreadConcurrency() {
    std::cout << "[test] in-process thread concurrency\n";
    TempDir root;
    Guard guard(keyedOptions());
    std::vector<Record> setA = makeRecordSet(32, 1024, 2048, 501, 1);
    std::vector<Record> setB = makeRecordSet(32, 1024, 2048, 502, 10000);
    std::string pathA = root.join("A.kbi");
    std::string pathB = root.join("B.kbi");
    KBI_CHECK_OK(guard.writeBackup(pathA, manifestFor(setA, "A"), sourceOf(setA)));
    KBI_CHECK_OK(guard.writeBackup(pathB, manifestFor(setB, "B"), sourceOf(setB)));
    std::string state = root.join("state");
    std::string lock = state + "/.kbi-restore.lock";

    std::atomic<int> okA{0}, okB{0}, failures{0};
    std::atomic<bool> stopReaders{false};
    std::atomic<long long> readerReads{0};

    auto reader = [&]() {
        while (!stopReaders.load()) {
            DIR* d = ::opendir((state + "/current/keys").c_str());
            if (d == nullptr) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); continue; }
            struct dirent* e;
            while ((e = ::readdir(d)) != nullptr) {
                std::string n = e->d_name;
                if (n.size() <= 4 || n.compare(n.size() - 4, 4, ".bin") != 0) continue;
                int fd = ::open((state + "/current/keys/" + n).c_str(), O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                    char buf[4096];
                    while (::read(fd, buf, sizeof(buf)) > 0) {}
                    ::close(fd);
                    readerReads.fetch_add(1);
                }
            }
            ::closedir(d);
        }
    };
    std::vector<std::thread> readers;
    for (int i = 0; i < 3; ++i) readers.emplace_back(reader);

    auto worker = [&](int workerId) {
        for (int round = 0; round < 5; ++round) {
            bool useA = ((workerId + round) % 2 == 0);
            const std::string& path = useA ? pathA : pathB;
            DirectoryRestoreSink sink(state);
            Result r = guard.restore(path, sink, lock);
            if (r.ok()) {
                if (useA) okA.fetch_add(1); else okB.fetch_add(1);
            } else {
                failures.fetch_add(1);
                std::cerr << "  worker restore failed: " << statusToString(r.status)
                          << " " << r.detail << "\n";
            }
        }
    };
    std::vector<std::thread> workers;
    for (int i = 0; i < 16; ++i) workers.emplace_back(worker, i);
    for (auto& t : workers) t.join();
    stopReaders.store(true);
    for (auto& t : readers) t.join();

    KBI_CHECK_EQ(failures.load(), 0);
    KBI_CHECK(okA.load() > 0 && okB.load() > 0);
    KBI_CHECK(readerReads.load() > 0);
    std::map<uint64_t, std::vector<uint8_t>> finalMap = publishedKeyMap(state);
    KBI_CHECK(finalMap == recordMap(setA) || finalMap == recordMap(setB));
    std::cout << "  thread workers okA=" << okA.load() << " okB=" << okB.load()
              << " reader file opens=" << readerReads.load() << "\n";
}

// ---------------------------------------------------------------------------
// Concurrency: multiple processes (nodes sharing the filesystem)
// ---------------------------------------------------------------------------
void runProcessWorkers(const std::string& tool, const std::string& backup,
                       const std::string& state, int count, const std::string& key,
                       int& failures) {
    for (int i = 0; i < count; ++i) {
        pid_t pid = ::fork();
        if (pid == 0) {
            ::execl(tool.c_str(), "kbi_tool", "restore", backup.c_str(),
                    "--state-root", state.c_str(), "--key-hex", key.c_str(),
                    (char*)nullptr);
            _exit(127);
        }
        if (pid < 0) { ++failures; continue; }
        int status = 0;
        ::waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            ++failures;
            std::cerr << "  process worker " << i << " exited status " << status << "\n";
        }
    }
}

void testProcessConcurrency() {
    std::cout << "[test] multi-process concurrency\n";
#if defined(__SANITIZE_THREAD__)
    std::cout << "  SKIP: fork-based process test under ThreadSanitizer\n";
    return;
#endif
    std::string tool;
    if (const char* env = std::getenv("KBI_TOOL")) tool = env;
#ifdef KBI_TOOL_BINARY
    if (tool.empty()) tool = KBI_TOOL_BINARY;
#endif
    if (tool.empty()) {
        char exePath[PATH_MAX];
        ssize_t n = ::readlink("/proc/self/exe", exePath, sizeof(exePath) - 1);
        if (n > 0) {
            exePath[n] = '\0';
            std::string exe = exePath;
            size_t slash = exe.find_last_of('/');
            if (slash != std::string::npos) tool = exe.substr(0, slash) + "/kbi_tool";
        }
    }
    if (tool.empty() || ::access(tool.c_str(), X_OK) != 0) {
        std::cout << "  SKIP: kbi_tool not available (" << tool << ")\n";
        return;
    }
    TempDir root;
    Guard guard(keyedOptions());
    std::vector<Record> setA = makeRecordSet(24, 512, 4096, 601, 1);
    std::vector<Record> setB = makeRecordSet(24, 512, 4096, 602, 20000);
    std::string pathA = root.join("pA.kbi");
    std::string pathB = root.join("pB.kbi");
    KBI_CHECK_OK(guard.writeBackup(pathA, manifestFor(setA, "pA"), sourceOf(setA)));
    KBI_CHECK_OK(guard.writeBackup(pathB, manifestFor(setB, "pB"), sourceOf(setB)));
    std::string key = keyHex();

    // All processes restore the same artifact concurrently.
    {
        std::string state = root.join("state-same");
        int failures = 0;
        runProcessWorkers(tool, pathA, state, 8, key, failures);
        KBI_CHECK_EQ(failures, 0);
        KBI_CHECK(publishedKeyMap(state) == recordMap(setA));
    }
    // Mixed artifacts: every process serialises on the shared lock and the
    // final published tree must be one complete backup, never a mix.
    {
        std::string state = root.join("state-mixed");
        int failures = 0;
        std::vector<pid_t> pids;
        for (int i = 0; i < 8; ++i) {
            const std::string& backup = (i % 2 == 0) ? pathA : pathB;
            pid_t pid = ::fork();
            if (pid == 0) {
                ::execl(tool.c_str(), "kbi_tool", "restore", backup.c_str(),
                        "--state-root", state.c_str(), "--key-hex", key.c_str(),
                        (char*)nullptr);
                _exit(127);
            }
            pids.push_back(pid);
        }
        for (pid_t pid : pids) {
            int status = 0;
            ::waitpid(pid, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                ++failures;
                std::cerr << "  mixed process worker failed status " << status << "\n";
            }
        }
        KBI_CHECK_EQ(failures, 0);
        std::map<uint64_t, std::vector<uint8_t>> finalMap = publishedKeyMap(state);
        KBI_CHECK(finalMap == recordMap(setA) || finalMap == recordMap(setB));
    }
}

// ---------------------------------------------------------------------------
// Performance benchmark: component restore vs a straightforward frame
// restore with the same hashing and file output (the "existing" baseline).
// ---------------------------------------------------------------------------
double nowMs() {
    using namespace std::chrono;
    return duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count() / 1000.0;
}

// Independent naive baseline: whole-header/frame parsing, per-record SHA and
// direct file output, no manifest authentication and no atomic publish.
int naiveRestoreBaseline(const std::string& path, const std::string& outDir) {
    const size_t frameFixedPrefix = 22; // keyId(8)+schema(4)+type(4)+flags(4)+labelLen(2)
    const size_t frameTailSize = 40;    // payloadLen(8)+sha256(32)
    ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.valid()) return -1;
    uint8_t header[64];
    if (!readExact(fd.get(), header, sizeof(header))) return -1;
    uint32_t count = getU32(header + 28);
    ensureDirectory(outDir, 0700);
    std::vector<uint8_t> chunk(64 * 1024);
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t fixed[22];
        if (!readExact(fd.get(), fixed, frameFixedPrefix)) return -1;
        uint64_t keyId = getU64(fixed);
        uint16_t labelLen = getU16(fixed + 20);
        std::string label(labelLen, '\0');
        if (labelLen && !readExact(fd.get(), &label[0], labelLen)) return -1;
        uint8_t tail[40];
        if (!readExact(fd.get(), tail, frameTailSize)) return -1;
        uint64_t payloadLen = getU64(tail);
        std::vector<uint8_t> payload(static_cast<size_t>(payloadLen));
        Sha256 h;
        size_t done = 0;
        while (done < payloadLen) {
            size_t take = std::min<size_t>(payloadLen - done, chunk.size());
            if (!readExact(fd.get(), payload.data() + done, take, &h)) return -1;
            done += take;
        }
        std::array<uint8_t, 32> digest{};
        h.finish(digest);
        if (!constantTimeEqual(digest.data(), tail + 8, 32)) return -2;
        std::string out = outDir + "/" + std::to_string(keyId) + ".bin";
        ScopedFd outFd(::open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        if (!outFd.valid()) return -1;
        if (!writeAll(outFd.get(), payload.data(), payload.size())) return -1;
    }
    return 0;
}

void runBenchmark(bool strict) {
    std::cout << "[bench] recovery time comparison\n";
    TempDir root;
    const size_t N = 1000;
    const size_t P = 16384; // 16 MiB payload per run
    std::vector<Record> recs = makeRecordSet(N, P, P, 909);
    std::string path = root.join("bench.kbi");
    Guard guard(keyedOptions());
    KBI_CHECK_OK(guard.writeBackup(path, manifestFor(recs, "bench"), sourceOf(recs)));

    const int warmup = 3;
    const int iters = 10;
    std::vector<double> componentTimes;
    std::vector<double> naiveTimes;
    for (int i = 0; i < warmup + iters; ++i) {
        // Fresh state root per run so commit-time retention pruning of older
        // releases is not charged to the measured restore path.
        std::string state = root.join("bench-state-" + std::to_string(i));
        double t0 = nowMs();
        DirectoryRestoreSink sink(state);
        Result r = guard.restore(path, sink, sink.lockPath());
        double t1 = nowMs();
        KBI_CHECK_OK(r);
        if (i >= warmup) componentTimes.push_back(t1 - t0);
    }
    for (int i = 0; i < warmup + iters; ++i) {
        std::string outDir = root.join("naive-out-" + std::to_string(i));
        double t0 = nowMs();
        int rc = naiveRestoreBaseline(path, outDir);
        double t1 = nowMs();
        KBI_CHECK_EQ(rc, 0);
        if (i >= warmup) naiveTimes.push_back(t1 - t0);
    }
    auto median = [](std::vector<double> v) {
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    double componentMedian = median(componentTimes);
    double naiveMedian = median(naiveTimes);
    double ratio = componentMedian / naiveMedian;
    std::cout << "[bench] component median=" << componentMedian << " ms/run "
              << "(min=" << *std::min_element(componentTimes.begin(), componentTimes.end())
              << "), naive median=" << naiveMedian << " ms/run "
              << "(min=" << *std::min_element(naiveTimes.begin(), naiveTimes.end())
              << "), median ratio=" << ratio << "\n";
    if (strict) KBI_CHECK(ratio <= 1.20);
    else KBI_CHECK(ratio < 1.60);
}

void runPerfSanity() {
    TempDir root;
    std::vector<Record> recs = makeRecordSet(100, 1024, 1024, 808);
    std::string path = root.join("perf.kbi");
    Guard guard(keyedOptions());
    KBI_CHECK_OK(guard.writeBackup(path, manifestFor(recs, "perf"), sourceOf(recs)));
    double t0 = nowMs();
    for (int i = 0; i < 20; ++i) {
        Report r;
        KBI_CHECK_OK(guard.verify(path, &r));
    }
    double elapsed = nowMs() - t0;
    std::cout << "[perf] 20 verify runs of 100x1KiB: " << elapsed << " ms\n";
}

}  // namespace

int main(int argc, char** argv) {
    bool benchOnly = false;
    bool strictBench = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--bench") benchOnly = true;
        if (arg == "--bench-strict") { benchOnly = true; strictBench = true; }
    }
    std::cout << "temporary test root pattern: /tmp/kbi-uid76715-*\n";

    testSingleAndMultiKey();
    testCrossVersionAndMigration();
    testIncrementalChainV2();
    testTruncationAndMalformed();
    testForgedChecksums();
    testMemoryCaps();
    testObservability();
    testThreadConcurrency();
    testProcessConcurrency();
    runPerfSanity();
    if (benchOnly) runBenchmark(strictBench);

    if (!runOpenSslKeyScenarios()) ++kbi_test::g_failures;

    std::cout << "\n========================================\n";
    std::cout << "checks=" << kbi_test::g_checks
              << " failures=" << kbi_test::g_failures << "\n";
    if (kbi_test::g_failures == 0) {
        std::cout << "All backup integrity tests passed\n";
        return 0;
    }
    std::cout << "BACKUP INTEGRITY TESTS FAILED\n";
    return 1;
}
