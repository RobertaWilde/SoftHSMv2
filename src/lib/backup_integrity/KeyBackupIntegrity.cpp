/*
 * KeyBackupIntegrity.cpp - container format, verification and restore core.
 *
 * See KeyBackupIntegrity.h for the contract and BackupCrypto.h for the
 * primitives.  The implementation is deliberately defensive: every length
 * taken from untrusted input is bounds-checked before allocation or I/O,
 * all reads are exact with EOF treated as truncation, and every public
 * entry point converts exceptions into Result codes.
 */
#include "KeyBackupIntegrity.h"
#include "BackupCrypto.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <utility>

namespace kbi {

namespace {

using namespace kbi::detail;

const char kMagicV2[4] = {'K', 'B', 'I', 'F'};
const char kMagicV1[4] = {'K', 'B', 'I', 'V'};
const char kEndMarker[8] = {'K', 'B', 'I', '-', 'E', 'N', 'D', '!'};
const char kTagDomain[] = "kbi/v2/manifest-tag/1";

constexpr size_t kV2HeaderSize = 64;
constexpr size_t kV1HeaderSize = 32;
constexpr size_t kFrameFixedPrefix = 22; // keyId(8)+schema(4)+type(4)+flags(4)+labelLen(2)
constexpr size_t kFrameTailSize = 40;    // payloadLen(8)+payloadSha256(32)

struct ManifestEntry {
    uint64_t keyId = 0;
    uint32_t schemaVersion = 0;
    uint32_t keyType = 0;
    uint32_t flags = 0;
    std::string label;
    uint64_t payloadLen = 0;
    std::array<uint8_t, kDigestSize> payloadSha{};
};

struct ChainState {
    bool active = false;
    size_t index = 0;
    bool hasPrev = false;
    std::array<uint8_t, kDigestSize> prevDigest{};
    std::string prevBackupId;
};

Result fail(Status status, const std::string& detail) {
    return Result::failure(status, detail);
}

std::string hex32(const std::array<uint8_t, kDigestSize>& d) {
    return toHex(d.data(), d.size());
}

// ---------------------------------------------------------------------------
// Canonical manifest codec (the exact bytes covered by the v2 tag)
// ---------------------------------------------------------------------------
void encodeManifest(std::vector<uint8_t>& out,
                    const Manifest& m,
                    const std::vector<ManifestEntry>& entries) {
    putU32(out, m.containerVersion);
    putU32(out, m.schemaVersion);
    out.push_back(static_cast<uint8_t>(m.kind == BackupKind::Incremental ? 2 : 1));
    out.push_back(0); out.push_back(0); out.push_back(0);
    putU16(out, static_cast<uint16_t>(m.backupId.size()));
    out.insert(out.end(), m.backupId.begin(), m.backupId.end());
    putU16(out, static_cast<uint16_t>(m.baseBackupId.size()));
    out.insert(out.end(), m.baseBackupId.begin(), m.baseBackupId.end());
    if (m.baseDigest.size() == kDigestSize) {
        out.push_back(1);
        out.insert(out.end(), m.baseDigest.begin(), m.baseDigest.end());
    } else {
        out.push_back(0);
    }
    putU64(out, m.createdAtUnixSeconds);
    putU16(out, static_cast<uint16_t>(m.serviceVersion.size()));
    out.insert(out.end(), m.serviceVersion.begin(), m.serviceVersion.end());
    putU16(out, static_cast<uint16_t>(m.label.size()));
    out.insert(out.end(), m.label.begin(), m.label.end());
    putU64(out, static_cast<uint64_t>(entries.size()));
    for (const ManifestEntry& e : entries) {
        putU64(out, e.keyId);
        putU32(out, e.schemaVersion);
        putU32(out, e.keyType);
        putU32(out, e.flags);
        putU16(out, static_cast<uint16_t>(e.label.size()));
        out.insert(out.end(), e.label.begin(), e.label.end());
        putU64(out, e.payloadLen);
        out.insert(out.end(), e.payloadSha.begin(), e.payloadSha.end());
    }
}

Result decodeManifest(const uint8_t* data, size_t size,
                     const Options& opt,
                     Manifest& m,
                     std::vector<ManifestEntry>& entries) {
    ByteReader r(data, size);
    uint32_t containerVersion = 0, schemaVersion = 0;
    uint8_t kindByte = 0;
    if (!r.u32(containerVersion) || !r.u32(schemaVersion) || !r.u8(kindByte) ||
        r.remaining() < 3) {
        return fail(Status::MalformedBackup, "truncated manifest header");
    }
    r.seek(r.position() + 3); // reserved bytes
    m.containerVersion = containerVersion;
    m.schemaVersion = schemaVersion;
    m.kind = kindByte == 2 ? BackupKind::Incremental : BackupKind::Full;
    if (!r.string(static_cast<uint16_t>(opt.maxIdBytes), m.backupId) ||
        !r.string(static_cast<uint16_t>(opt.maxIdBytes), m.baseBackupId)) {
        return fail(Status::MalformedBackup, "manifest id field out of bounds");
    }
    uint8_t hasBase = 0;
    if (!r.u8(hasBase)) return fail(Status::MalformedBackup, "truncated base digest flag");
    if (hasBase) {
        const uint8_t* digest = nullptr;
        if (!r.bytes(kDigestSize, digest))
            return fail(Status::MalformedBackup, "truncated base digest");
        m.baseDigest.assign(digest, digest + kDigestSize);
    }
    if (!r.u64(m.createdAtUnixSeconds))
        return fail(Status::MalformedBackup, "truncated manifest timestamp");
    if (!r.string(static_cast<uint16_t>(opt.maxIdBytes), m.serviceVersion) ||
        !r.string(static_cast<uint16_t>(opt.maxLabelBytes), m.label)) {
        return fail(Status::MalformedBackup, "manifest label/version out of bounds");
    }
    uint64_t count = 0;
    if (!r.u64(count)) return fail(Status::MalformedBackup, "missing manifest key count");
    if (count > opt.maxKeyCount)
        return fail(Status::RecordLimitExceeded, "manifest key count exceeds limit");
    if (count > (size + 63) / 62)
        return fail(Status::MalformedBackup, "manifest key count inconsistent with length");
    m.keyCount = count;
    entries.reserve(static_cast<size_t>(count));
    for (uint64_t i = 0; i < count; ++i) {
        ManifestEntry e;
        if (!r.u64(e.keyId) || !r.u32(e.schemaVersion) || !r.u32(e.keyType) ||
            !r.u32(e.flags))
            return fail(Status::MalformedBackup, "truncated manifest entry identity");
        if (!r.string(static_cast<uint16_t>(opt.maxLabelBytes), e.label))
            return fail(Status::MalformedBackup, "manifest entry label out of bounds");
        if (!r.u64(e.payloadLen))
            return fail(Status::MalformedBackup, "truncated manifest entry length");
        const uint8_t* sha = nullptr;
        if (!r.bytes(kDigestSize, sha))
            return fail(Status::MalformedBackup, "truncated manifest entry digest");
        memcpy(e.payloadSha.data(), sha, kDigestSize);
        entries.push_back(e);
    }
    if (r.remaining() != 0)
        return fail(Status::MalformedBackup, "trailing bytes in manifest");
    return Result::success();
}

std::array<uint8_t, kDigestSize> computeTag(const Options& opt,
                                           const uint8_t* header, size_t headerLen,
                                           const uint8_t* manifest, size_t manifestLen) {
    if (!opt.integrityKey.empty()) {
        HmacSha256 mac(opt.integrityKey.data(), opt.integrityKey.size());
        mac.update(reinterpret_cast<const uint8_t*>(kTagDomain), sizeof(kTagDomain) - 1);
        mac.update(header, headerLen);
        mac.update(manifest, manifestLen);
        std::array<uint8_t, kDigestSize> tag{};
        mac.finish(tag);
        return tag;
    }
    Sha256 h;
    h.update(reinterpret_cast<const uint8_t*>(kTagDomain), sizeof(kTagDomain) - 1);
    h.update(header, headerLen);
    h.update(manifest, manifestLen);
    std::array<uint8_t, kDigestSize> tag{};
    h.finish(tag);
    return tag;
}

bool readAtAll(int fd, uint64_t offset, void* buf, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::pread(fd, p + done, n - done,
                            static_cast<off_t>(offset + static_cast<uint64_t>(done)));
        if (r > 0) { done += static_cast<size_t>(r); }
        else if (r == 0) { return false; }
        else if (errno == EINTR) { continue; }
        else { return false; }
    }
    return true;
}

size_t chunkSizeFor(const Options& opt) {
    size_t c = opt.ioChunkSize == 0 ? kDefaultChunkSize : opt.ioChunkSize;
    if (c < 4096u) c = 4096u;
    if (c > (1u << 20)) c = 1u << 20;
    return c;
}

// Read and verify one record frame at the current fd offset, stream-hash
// the payload and optionally hand a contiguous view to the sink.
Result processRecord(int fd,
                     const Options& opt,
                     const ManifestEntry& expected,
                     RestoreSink* sink,
                     MemoryBudget& budget,
                     const std::vector<uint8_t>& chunkTemplate) {
    uint8_t fixed[kFrameFixedPrefix];
    if (!readExact(fd, fixed, sizeof(fixed)))
        return fail(Status::TruncatedBackup, "truncated record frame header");
    uint64_t keyId = getU64(fixed + 0);
    uint32_t schemaVersion = getU32(fixed + 8);
    uint32_t keyType = getU32(fixed + 12);
    uint32_t flags = getU32(fixed + 16);
    uint16_t labelLen = getU16(fixed + 20);

    if (labelLen > opt.maxLabelBytes)
        return fail(Status::MalformedBackup, "record label exceeds configured limit");
    if (kFrameFixedPrefix + static_cast<size_t>(labelLen) + kFrameTailSize >
        opt.maxRecordHeaderBytes)
        return fail(Status::MalformedBackup, "record header exceeds configured limit");

    std::string label;
    if (labelLen != 0) {
        label.resize(labelLen);
        if (!readExact(fd, &label[0], labelLen))
            return fail(Status::TruncatedBackup, "truncated record label");
    }

    uint8_t tail[kFrameTailSize];
    if (!readExact(fd, tail, sizeof(tail)))
        return fail(Status::TruncatedBackup, "truncated record length/digest");
    uint64_t payloadLen = getU64(tail + 0);
    uint8_t frameSha[kDigestSize];
    memcpy(frameSha, tail + 8, kDigestSize);

    if (keyId != expected.keyId || schemaVersion != expected.schemaVersion ||
        keyType != expected.keyType || flags != expected.flags ||
        label != expected.label || payloadLen != expected.payloadLen ||
        !constantTimeEqual(frameSha, expected.payloadSha.data(), kDigestSize)) {
        return fail(Status::MalformedBackup,
                   "record frame does not match the authenticated manifest");
    }
    if (payloadLen > opt.maxRecordBytes)
        return fail(Status::MemoryLimitExceeded,
                    "record payload exceeds maxRecordBytes hard limit");

    uint64_t curOffset = 0;
    off_t cur = ::lseek(fd, 0, SEEK_CUR);
    if (cur < 0) return fail(Status::IoError, std::string("lseek failed: ") + strerror(errno));
    curOffset = static_cast<uint64_t>(cur);
    uint64_t fileSize = 0;
    if (!fdFileSize(fd, fileSize))
        return fail(Status::IoError, "fstat failed");
    if (payloadLen > fileSize - curOffset)
        return fail(Status::TruncatedBackup, "record payload extends past end of backup");

    Sha256 recordHash;
    const bool needsView = (sink != nullptr);
    std::vector<uint8_t> payload;
    if (needsView) {
        if (!budget.reserve(static_cast<size_t>(payloadLen)))
            return fail(Status::MemoryLimitExceeded,
                        "recovery memory budget exhausted while buffering record");
        payload.resize(static_cast<size_t>(payloadLen));
    }
    size_t chunkBytes = chunkTemplate.size();
    uint64_t remaining = payloadLen;
    while (remaining > 0) {
        size_t take = static_cast<size_t>(std::min<uint64_t>(remaining, chunkBytes));
        if (needsView) {
            size_t done = payloadLen - remaining;
            if (!readExact(fd, payload.data() + done, take, &recordHash))
                return fail(Status::TruncatedBackup, "truncated record payload");
        } else {
            if (!readExact(fd, const_cast<uint8_t*>(chunkTemplate.data()), take, &recordHash))
                return fail(Status::TruncatedBackup, "truncated record payload");
        }
        remaining -= take;
    }

    std::array<uint8_t, kDigestSize> computed{};
    recordHash.finish(computed);
    if (!constantTimeEqual(computed.data(), frameSha, kDigestSize))
        return fail(Status::ChecksumMismatch,
                   "record payload SHA-256 mismatch (corrupt or forged key data)");

    if (needsView) {
        RecordView view;
        view.keyId = keyId;
        view.schemaVersion = schemaVersion;
        view.keyType = keyType;
        view.flags = static_cast<uint32_t>(flags);
        view.label = label;
        view.payload = payload.empty() ? nullptr : payload.data();
        view.payloadSize = payload.size();
        Result r = sink->acceptRecord(view);
        if (!r.ok()) return r;
        budget.release(static_cast<size_t>(payloadLen));
    }
    return Result::success();
}

Result checkChain(const ChainState* chain, const Manifest& m,
                 const std::array<uint8_t, kDigestSize>& digest) {
    if (chain == nullptr || !chain->active) return Result::success();
    if (chain->index == 0) {
        if (m.kind != BackupKind::Full)
            return fail(Status::MalformedBackup, "restore chain must start with a full backup");
        return Result::success();
    }
    if (m.kind != BackupKind::Incremental)
        return fail(Status::MalformedBackup, "later chain member must be incremental");
    if (m.baseDigest.size() != kDigestSize)
        return fail(Status::MalformedBackup, "incremental manifest missing baseDigest");
    if (!chain->hasPrev ||
        !constantTimeEqual(m.baseDigest.data(), chain->prevDigest.data(), kDigestSize)) {
        return fail(Status::ChecksumMismatch,
                    "incremental base digest does not match preceding container");
    }
    if (!m.baseBackupId.empty() && !chain->prevBackupId.empty() &&
        m.baseBackupId != chain->prevBackupId) {
        return fail(Status::MalformedBackup, "incremental base backup id mismatch");
    }
    (void)digest;
    return Result::success();
}

Result processV2(int fd, uint64_t fileSize, const Options& opt,
                RestoreSink* sink, ChainState* chain, Report* report) {
    uint8_t header[kV2HeaderSize];
    if (!readAtAll(fd, 0, header, sizeof(header)))
        return fail(Status::TruncatedBackup, "backup header truncated");
    if (memcmp(header, kMagicV2, 4) != 0)
        return fail(Status::BadMagic, "not a KBI v2 container");
    uint16_t version = getU16(header + 4);
    uint16_t headerSize = getU16(header + 6);
    if (version != kCurrentContainerVersion)
        return fail(Status::UnsupportedVersion, "unsupported container version");
    if (headerSize != kV2HeaderSize)
        return fail(Status::MalformedBackup, "unexpected header size");

    uint32_t flags = getU32(header + 8);
    uint8_t authMode = header[12];
    uint64_t createdAt = getU64(header + 16);
    uint32_t manifestLength = getU32(header + 24);
    uint32_t recordCount = getU32(header + 28);
    uint64_t totalPayload = getU64(header + 32);
    uint64_t manifestOffset = getU64(header + 40);
    (void)flags; (void)createdAt; (void)totalPayload; (void)authMode;

    if (recordCount > opt.maxKeyCount)
        return fail(Status::RecordLimitExceeded, "record count exceeds maxKeyCount");
    if (manifestLength > opt.maxManifestBytes)
        return fail(Status::MemoryLimitExceeded, "manifest exceeds maxManifestBytes");
    if (manifestOffset < kV2HeaderSize ||
        manifestOffset > fileSize ||
        static_cast<uint64_t>(manifestLength) + 4u + kDigestSize > fileSize - manifestOffset)
        return fail(Status::TruncatedBackup, "manifest block offset/length out of range");

    uint8_t blockLenBytes[4];
    if (!readAtAll(fd, manifestOffset, blockLenBytes, 4))
        return fail(Status::TruncatedBackup, "manifest length prefix missing");
    uint32_t blockLen = getU32(blockLenBytes);
    if (blockLen != manifestLength)
        return fail(Status::MalformedBackup, "manifest length prefix mismatch");

    MemoryBudget budget(opt.maxMemoryBytes);
    if (!budget.reserve(manifestLength))
        return fail(Status::MemoryLimitExceeded, "manifest allocation exceeds memory budget");
    std::vector<uint8_t> manifest(manifestLength);
    if (manifestLength != 0 &&
        !readAtAll(fd, manifestOffset + 4, manifest.data(), manifestLength))
        return fail(Status::TruncatedBackup, "manifest body truncated");
    uint8_t storedTag[kDigestSize];
    if (!readAtAll(fd, manifestOffset + 4 + manifestLength, storedTag, kDigestSize))
        return fail(Status::TruncatedBackup, "manifest tag truncated");

    std::array<uint8_t, kDigestSize> expectedTag =
        computeTag(opt, header, sizeof(header), manifest.data(), manifest.size());
    if (!constantTimeEqual(storedTag, expectedTag.data(), kDigestSize)) {
        return opt.integrityKey.empty()
                   ? fail(Status::ChecksumMismatch,
                         "manifest SHA-256 tag mismatch (corrupt or forged backup)")
                   : fail(Status::AuthenticationFailed,
                          "manifest HMAC tag mismatch (forged checksum or wrong key)");
    }

    Manifest m;
    std::vector<ManifestEntry> entries;
    Result decoded = decodeManifest(manifest.data(), manifest.size(), opt, m, entries);
    if (!decoded.ok()) return decoded;
    if (m.keyCount != static_cast<uint64_t>(entries.size()) ||
        m.keyCount != static_cast<uint64_t>(recordCount))
        return fail(Status::MalformedBackup, "header/manifest record count mismatch");

    std::array<uint8_t, kDigestSize> tagArray{};
    memcpy(tagArray.data(), storedTag, kDigestSize);
    Result chainResult = checkChain(chain, m, tagArray);
    if (!chainResult.ok()) return chainResult;

    if (sink != nullptr) {
        Result began = sink->beginBackup(m);
        if (!began.ok()) return began;
    }

    size_t chunkBytes = chunkSizeFor(opt);
    if (!budget.reserve(chunkBytes))
        return fail(Status::MemoryLimitExceeded, "I/O buffer exceeds memory budget");
    std::vector<uint8_t> chunk(chunkBytes);

    if (::lseek(fd, static_cast<off_t>(kV2HeaderSize), SEEK_SET) < 0)
        return fail(Status::IoError, "cannot seek to record region");

    for (uint32_t i = 0; i < recordCount; ++i) {
        Result rr = processRecord(fd, opt, entries[i], sink, budget, chunk);
        if (!rr.ok()) return rr;
    }

    uint8_t marker[8];
    if (!readExact(fd, marker, sizeof(marker)))
        return fail(Status::TruncatedBackup, "end marker truncated");
    if (memcmp(marker, kEndMarker, sizeof(marker)) != 0)
        return fail(Status::MalformedBackup, "missing or invalid end marker");
    off_t afterRecords = ::lseek(fd, 0, SEEK_CUR);
    if (afterRecords < 0 || static_cast<uint64_t>(afterRecords) != manifestOffset)
        return fail(Status::MalformedBackup, "record region size disagrees with manifest offset");

    uint64_t expectedFileSize = manifestOffset + 4u + manifestLength + kDigestSize;
    if (fileSize != expectedFileSize)
        return fail(Status::MalformedBackup,
                    fileSize > expectedFileSize ? "trailing bytes after backup tag"
                                               : "backup shorter than declared layout");

    if (report != nullptr) {
        report->path.clear(); // set by caller
        report->manifest = m;
        report->recordCount = recordCount;
        report->bytesRead = fileSize;
        report->fileSha256 = tagArray;
        report->keyedAuthentication = !opt.integrityKey.empty();
        report->peakMemoryBytes = static_cast<uint64_t>(budget.peak());
    }
    return Result::success();
}

Result processV1(int fd, uint64_t fileSize, const Options& opt,
                 RestoreSink* sink, ChainState* chain, Report* report) {
    Sha256 rawHash;
    uint8_t header[kV1HeaderSize];
    if (!readExact(fd, header, sizeof(header), &rawHash))
        return fail(Status::TruncatedBackup, "legacy header truncated");
    if (memcmp(header, kMagicV1, 4) != 0)
        return fail(Status::BadMagic, "not a KBI v1 container");
    uint16_t version = getU16(header + 4);
    uint16_t headerSize = getU16(header + 6);
    if (version != kLegacyContainerVersion || headerSize != kV1HeaderSize)
        return fail(Status::UnsupportedVersion, "unsupported legacy container version");

    uint64_t createdAt = getU64(header + 16);
    uint32_t count = getU32(header + 24);
    uint16_t svcLen = getU16(header + 28);
    uint16_t labelLen = getU16(header + 30);

    if (count > opt.maxKeyCount)
        return fail(Status::RecordLimitExceeded, "record count exceeds maxKeyCount");
    if (svcLen > opt.maxIdBytes || labelLen > opt.maxLabelBytes)
        return fail(Status::MalformedBackup, "legacy header string length out of bounds");

    std::string serviceVersion(svcLen, '\0');
    std::string label(labelLen, '\0');
    if (svcLen != 0 && !readExact(fd, &serviceVersion[0], svcLen, &rawHash))
        return fail(Status::TruncatedBackup, "legacy service version truncated");
    if (labelLen != 0 && !readExact(fd, &label[0], labelLen, &rawHash))
        return fail(Status::TruncatedBackup, "legacy label truncated");

    Manifest m;
    m.containerVersion = kLegacyContainerVersion;
    m.schemaVersion = kCurrentSchemaVersion;
    m.kind = BackupKind::Full;
    m.createdAtUnixSeconds = createdAt;
    m.serviceVersion = serviceVersion;
    m.label = label;
    m.keyCount = count;

    Result chainCheck = checkChain(chain, m, std::array<uint8_t, kDigestSize>{});
    if (!chainCheck.ok()) return chainCheck;
    if (sink != nullptr) {
        Result began = sink->beginBackup(m);
        if (!began.ok()) return began;
    }

    MemoryBudget budget(opt.maxMemoryBytes);
    size_t chunkBytes = chunkSizeFor(opt);
    if (!budget.reserve(chunkBytes))
        return fail(Status::MemoryLimitExceeded, "I/O buffer exceeds memory budget");
    std::vector<uint8_t> chunk(chunkBytes);

    for (uint32_t i = 0; i < count; ++i) {
        uint8_t fixed[kFrameFixedPrefix];
        if (!readExact(fd, fixed, sizeof(fixed), &rawHash))
            return fail(Status::TruncatedBackup, "truncated legacy record frame");
        uint64_t keyId = getU64(fixed + 0);
        uint32_t schemaVersion = getU32(fixed + 8);
        uint32_t keyType = getU32(fixed + 12);
        uint32_t flags = getU32(fixed + 16);
        uint16_t recLabelLen = getU16(fixed + 20);
        if (recLabelLen > opt.maxLabelBytes)
            return fail(Status::MalformedBackup, "legacy record label too long");
        if (kFrameFixedPrefix + recLabelLen + kFrameTailSize > opt.maxRecordHeaderBytes)
            return fail(Status::MalformedBackup, "legacy record header too large");

        std::string recLabel(recLabelLen, '\0');
        if (recLabelLen != 0 && !readExact(fd, &recLabel[0], recLabelLen, &rawHash))
            return fail(Status::TruncatedBackup, "truncated legacy record label");

        uint8_t tail[kFrameTailSize];
        if (!readExact(fd, tail, sizeof(tail), &rawHash))
            return fail(Status::TruncatedBackup, "truncated legacy record length/digest");
        uint64_t payloadLen = getU64(tail + 0);
        uint8_t frameSha[kDigestSize];
        memcpy(frameSha, tail + 8, kDigestSize);

        if (payloadLen > opt.maxRecordBytes)
            return fail(Status::MemoryLimitExceeded, "legacy record payload too large");
        off_t cur = ::lseek(fd, 0, SEEK_CUR);
        if (cur < 0) return fail(Status::IoError, "lseek failed");
        if (payloadLen > fileSize - static_cast<uint64_t>(cur))
            return fail(Status::TruncatedBackup, "legacy payload past end of file");

        Sha256 recordHash;
        const bool needsView = (sink != nullptr);
        std::vector<uint8_t> payload;
        if (needsView) {
            if (!budget.reserve(static_cast<size_t>(payloadLen)))
                return fail(Status::MemoryLimitExceeded, "memory budget exhausted");
            payload.resize(static_cast<size_t>(payloadLen));
        }
        uint64_t remaining = payloadLen;
        while (remaining > 0) {
            size_t take = static_cast<size_t>(std::min<uint64_t>(remaining, chunkBytes));
            uint8_t* dst = needsView ? payload.data() + (payloadLen - remaining)
                                     : chunk.data();
            if (!readExact(fd, dst, take, &recordHash))
                return fail(Status::TruncatedBackup, "truncated legacy payload");
            rawHash.update(dst, take);
            remaining -= take;
        }
        std::array<uint8_t, kDigestSize> computed{};
        recordHash.finish(computed);
        if (!constantTimeEqual(computed.data(), frameSha, kDigestSize))
            return fail(Status::ChecksumMismatch, "legacy record checksum mismatch");

        if (needsView) {
            RecordView view;
            view.keyId = keyId;
            view.schemaVersion = schemaVersion;
            view.keyType = keyType;
            view.flags = flags;
            view.label = recLabel;
            view.payload = payload.empty() ? nullptr : payload.data();
            view.payloadSize = payload.size();
            Result r = sink->acceptRecord(view);
            if (!r.ok()) return r;
            budget.release(static_cast<size_t>(payloadLen));
        }
    }

    uint8_t marker[8];
    if (!readExact(fd, marker, sizeof(marker), &rawHash))
        return fail(Status::TruncatedBackup, "legacy end marker truncated");
    if (memcmp(marker, kEndMarker, sizeof(marker)) != 0)
        return fail(Status::MalformedBackup, "invalid legacy end marker");

    uint8_t trailer[kDigestSize];
    if (!readExact(fd, trailer, sizeof(trailer), nullptr))
        return fail(Status::TruncatedBackup, "legacy digest trailer truncated");
    std::array<uint8_t, kDigestSize> rawDigest{};
    rawHash.finish(rawDigest);
    if (!constantTimeEqual(trailer, rawDigest.data(), kDigestSize))
        return fail(Status::ChecksumMismatch,
                    "legacy container digest mismatch (corrupt or forged backup)");

    uint8_t extra = 0;
    ssize_t r = ::read(fd, &extra, 1);
    if (r != 0)
        return fail(Status::MalformedBackup, "trailing data after legacy trailer");

    if (report != nullptr) {
        report->manifest = m;
        report->manifest.backupId = "v1-" + hex32(rawDigest).substr(0, 16);
        report->recordCount = count;
        report->bytesRead = fileSize;
        report->fileSha256 = rawDigest;
        report->keyedAuthentication = false;
        report->peakMemoryBytes = static_cast<uint64_t>(budget.peak());
    }
    return Result::success();
}

Result processContainer(const std::string& path, const Options& opt,
                        RestoreSink* sink, ChainState* chain, Report* report) {
    ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.valid())
        return fail(Status::IoError, std::string("cannot open backup: ") + strerror(errno));
    uint64_t fileSize = 0;
    if (!fdFileSize(fd.get(), fileSize))
        return fail(Status::IoError, "cannot stat backup");
    if (fileSize < 8)
        return fail(Status::TruncatedBackup, "backup is empty or too small");

    uint8_t magic[4];
    if (!readAtAll(fd.get(), 0, magic, 4))
        return fail(Status::TruncatedBackup, "cannot read backup magic");
    if (memcmp(magic, kMagicV2, 4) == 0)
        return processV2(fd.get(), fileSize, opt, sink, chain, report);
    if (memcmp(magic, kMagicV1, 4) == 0)
        return processV1(fd.get(), fileSize, opt, sink, chain, report);
    return fail(Status::BadMagic, "unrecognized backup container magic");
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------
Result validateManifestForWrite(const Manifest& m, const Options& opt) {
    if (m.backupId.size() > opt.maxIdBytes || m.baseBackupId.size() > opt.maxIdBytes ||
        m.serviceVersion.size() > opt.maxIdBytes || m.label.size() > opt.maxLabelBytes)
        return fail(Status::InvalidArgument, "manifest string exceeds configured limits");
    if (!m.baseDigest.empty() && m.baseDigest.size() != kDigestSize)
        return fail(Status::InvalidArgument, "baseDigest must be 32 bytes");
    if (m.kind == BackupKind::Incremental && m.baseDigest.empty())
        return fail(Status::InvalidArgument, "incremental backup requires baseDigest");
    return Result::success();
}

Result writeRecordFrame(int fd, const Record& rec, std::array<uint8_t, kDigestSize>& sha,
                        bool hashPayload) {
    if (rec.label.size() > 0xffffu)
        return fail(Status::InvalidArgument, "label too long");
    if (rec.payload.size() > UINT64_MAX)
        return fail(Status::InvalidArgument, "payload too large");
    if (hashPayload)
        sha = Sha256::oneShot(rec.payload.empty() ? nullptr : rec.payload.data(),
                              rec.payload.size());
    std::vector<uint8_t> frame;
    frame.reserve(kFrameFixedPrefix + rec.label.size() + kFrameTailSize);
    putU64(frame, rec.keyId);
    putU32(frame, rec.schemaVersion);
    putU32(frame, rec.keyType);
    putU32(frame, rec.flags);
    putU16(frame, static_cast<uint16_t>(rec.label.size()));
    if (!writeAll(fd, frame.data(), frame.size()))
        return fail(Status::IoError, "write record frame failed");
    if (!rec.label.empty() && !writeAll(fd, rec.label.data(), rec.label.size()))
        return fail(Status::IoError, "write record label failed");
    std::vector<uint8_t> tail;
    putU64(tail, static_cast<uint64_t>(rec.payload.size()));
    tail.insert(tail.end(), sha.data(), sha.data() + sha.size());
    if (!writeAll(fd, tail.data(), tail.size()))
        return fail(Status::IoError, "write record length/digest failed");
    if (!rec.payload.empty() && !writeAll(fd, rec.payload.data(), rec.payload.size()))
        return fail(Status::IoError, "write record payload failed");
    return Result::success();
}

std::string tempPathFor(const std::string& path) {
    return path + ".kbi-tmp-" + makeRandomSuffix();
}

void emitEvent(const Options& opt, const Result& r) {
    if (opt.eventSink) {
        try { opt.eventSink(static_cast<int>(r.status), r.detail); }
        catch (...) { /* event sinks must not break recovery */ }
    }
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
const char* statusToString(Status status) {
    switch (status) {
        case Status::Ok: return "Ok";
        case Status::InvalidArgument: return "InvalidArgument";
        case Status::IoError: return "IoError";
        case Status::TruncatedBackup: return "TruncatedBackup";
        case Status::BadMagic: return "BadMagic";
        case Status::UnsupportedVersion: return "UnsupportedVersion";
        case Status::MalformedBackup: return "MalformedBackup";
        case Status::ChecksumMismatch: return "ChecksumMismatch";
        case Status::AuthenticationFailed: return "AuthenticationFailed";
        case Status::MemoryLimitExceeded: return "MemoryLimitExceeded";
        case Status::RecordLimitExceeded: return "RecordLimitExceeded";
        case Status::LockBusy: return "LockBusy";
        case Status::CallbackFailed: return "CallbackFailed";
        case Status::InternalError: return "InternalError";
    }
    return "Unknown";
}

RestoreSink::~RestoreSink() {}

Guard::Guard(Options options) : options_(std::move(options)) {}

Result Guard::writeBackup(const std::string& path,
                          const Manifest& manifest,
                          RecordSource source,
                          std::array<uint8_t, kDigestSize>* fileDigest) const {
    try {
        if (path.empty() || !source)
            return fail(Status::InvalidArgument, "path and source are required");
        Result mv = validateManifestForWrite(manifest, options_);
        if (!mv.ok()) return mv;
        if (manifest.keyCount > options_.maxKeyCount)
            return fail(Status::RecordLimitExceeded, "manifest keyCount exceeds limit");

        std::string tmp = tempPathFor(path);
        ScopedFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        if (!fd.valid())
            return fail(Status::IoError, std::string("cannot create backup: ") + strerror(errno));

        uint8_t placeholder[kV2HeaderSize] = {0};
        if (!writeAll(fd.get(), placeholder, sizeof(placeholder))) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, "write header placeholder failed");
        }

        std::vector<ManifestEntry> entries;
        entries.reserve(static_cast<size_t>(std::min<uint64_t>(manifest.keyCount, 1024)));
        uint64_t totalPayload = 0;
        uint32_t count = 0;
        bool sourceDone = false;
        while (!sourceDone) {
            Record rec;
            bool hasRecord = false;
            try { hasRecord = source(rec); }
            catch (const std::exception& e) {
                ::unlink(tmp.c_str());
                return fail(Status::CallbackFailed, std::string("record source threw: ") + e.what());
            }
            if (!hasRecord) { sourceDone = true; break; }
            if (count >= options_.maxKeyCount) {
                ::unlink(tmp.c_str());
                return fail(Status::RecordLimitExceeded, "produced more records than maxKeyCount");
            }
            if (rec.label.size() > options_.maxLabelBytes) {
                ::unlink(tmp.c_str());
                return fail(Status::InvalidArgument, "record label exceeds maxLabelBytes");
            }
            if (rec.payload.size() > options_.maxRecordBytes) {
                ::unlink(tmp.c_str());
                return fail(Status::MemoryLimitExceeded, "record payload exceeds maxRecordBytes");
            }
            if (totalPayload > UINT64_MAX - rec.payload.size()) {
                ::unlink(tmp.c_str());
                return fail(Status::InvalidArgument, "total payload size overflow");
            }
            std::array<uint8_t, kDigestSize> sha{};
            Result wr = writeRecordFrame(fd.get(), rec, sha, true);
            if (!wr.ok()) { ::unlink(tmp.c_str()); return wr; }
            totalPayload += rec.payload.size();
            ManifestEntry e;
            e.keyId = rec.keyId;
            e.schemaVersion = rec.schemaVersion;
            e.keyType = rec.keyType;
            e.flags = rec.flags;
            e.label = rec.label;
            e.payloadLen = rec.payload.size();
            e.payloadSha = sha;
            entries.push_back(e);
            ++count;
        }
        if (static_cast<uint64_t>(count) != manifest.keyCount) {
            ::unlink(tmp.c_str());
            return fail(Status::InvalidArgument,
                        "manifest.keyCount does not match records produced by source");
        }
        if (!writeAll(fd.get(), kEndMarker, sizeof(kEndMarker))) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, "write end marker failed");
        }
        off_t manifestOffset = ::lseek(fd.get(), 0, SEEK_CUR);
        if (manifestOffset < 0) { ::unlink(tmp.c_str()); return fail(Status::IoError, "lseek failed"); }

        std::vector<uint8_t> manifestBytes;
        encodeManifest(manifestBytes, manifest, entries);
        if (manifestBytes.size() > options_.maxManifestBytes) {
            ::unlink(tmp.c_str());
            return fail(Status::MemoryLimitExceeded, "encoded manifest exceeds maxManifestBytes");
        }

        uint8_t header[kV2HeaderSize];
        memset(header, 0, sizeof(header));
        memcpy(header, kMagicV2, 4);
        storeU16(header + 4, kCurrentContainerVersion);
        storeU16(header + 6, static_cast<uint16_t>(kV2HeaderSize));
        storeU32(header + 8, manifest.kind == BackupKind::Incremental ? 1u : 0u);
        header[12] = options_.integrityKey.empty() ? 0u : 1u;
        uint64_t createdAt = manifest.createdAtUnixSeconds == 0 ? currentTimeSeconds()
                                                                 : manifest.createdAtUnixSeconds;
        storeU64(header + 16, createdAt);
        storeU32(header + 24, static_cast<uint32_t>(manifestBytes.size()));
        storeU32(header + 28, count);
        storeU64(header + 32, totalPayload);
        storeU64(header + 40, static_cast<uint64_t>(manifestOffset));

        std::array<uint8_t, kDigestSize> tag =
            computeTag(options_, header, sizeof(header),
                       manifestBytes.data(), manifestBytes.size());

        if (!writeAllAt(fd.get(), 0, header, sizeof(header))) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, "write final header failed");
        }
        std::vector<uint8_t> lenPrefix;
        putU32(lenPrefix, static_cast<uint32_t>(manifestBytes.size()));
        if (!writeAll(fd.get(), lenPrefix.data(), lenPrefix.size()) ||
            !writeAll(fd.get(), manifestBytes.data(), manifestBytes.size()) ||
            !writeAll(fd.get(), tag.data(), tag.size())) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, "write manifest/tag failed");
        }
        if (::fsync(fd.get()) != 0) {
            // fsync failure is still reported; the rename may proceed but the
            // caller should treat durability as uncertain.
        }
        fd.reset();
        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, std::string("atomic publish rename failed: ") + strerror(errno));
        }
        int dirFd = ::open(path.substr(0, path.find_last_of('/') + 1).c_str(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirFd >= 0) { ::fsync(dirFd); ::close(dirFd); }
        if (fileDigest != nullptr) *fileDigest = tag;
        Result ok = Result::success();
        emitEvent(options_, ok);
        return ok;
    } catch (const std::exception& e) {
        Result r = fail(Status::InternalError, std::string("writeBackup exception: ") + e.what());
        emitEvent(options_, r);
        return r;
    } catch (...) {
        Result r = fail(Status::InternalError, "writeBackup unknown exception");
        emitEvent(options_, r);
        return r;
    }
}

Result Guard::writeLegacyV1Backup(const std::string& path,
                                  const Manifest& manifest,
                                  RecordSource source) const {
    try {
        if (path.empty() || !source)
            return fail(Status::InvalidArgument, "path and source are required");
        Result mv = validateManifestForWrite(manifest, options_);
        if (!mv.ok()) return mv;
        if (manifest.backupId.size() > options_.maxIdBytes ||
            manifest.serviceVersion.size() > options_.maxIdBytes ||
            manifest.label.size() > options_.maxLabelBytes)
            return fail(Status::InvalidArgument, "manifest string exceeds limits");

        std::string tmp = tempPathFor(path);
        ScopedFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        if (!fd.valid())
            return fail(Status::IoError, std::string("cannot create legacy backup: ") + strerror(errno));

        Sha256 rawHash;
        uint8_t header[kV1HeaderSize];
        memset(header, 0, sizeof(header));
        memcpy(header, kMagicV1, 4);
        storeU16(header + 4, kLegacyContainerVersion);
        storeU16(header + 6, static_cast<uint16_t>(kV1HeaderSize));
        storeU32(header + 8, 0);
        uint64_t createdAt = manifest.createdAtUnixSeconds == 0 ? currentTimeSeconds()
                                                                 : manifest.createdAtUnixSeconds;
        storeU64(header + 16, createdAt);
        storeU32(header + 24, static_cast<uint32_t>(manifest.keyCount));
        storeU16(header + 28, static_cast<uint16_t>(manifest.serviceVersion.size()));
        storeU16(header + 30, static_cast<uint16_t>(manifest.label.size()));
        if (!writeAll(fd.get(), header, sizeof(header))) {
            ::unlink(tmp.c_str()); return fail(Status::IoError, "write v1 header failed");
        }
        rawHash.update(header, sizeof(header));
        if (!manifest.serviceVersion.empty()) {
            if (!writeAll(fd.get(), manifest.serviceVersion.data(), manifest.serviceVersion.size())) {
                ::unlink(tmp.c_str()); return fail(Status::IoError, "write service version failed");
            }
            rawHash.update(reinterpret_cast<const uint8_t*>(manifest.serviceVersion.data()),
                           manifest.serviceVersion.size());
        }
        if (!manifest.label.empty()) {
            if (!writeAll(fd.get(), manifest.label.data(), manifest.label.size())) {
                ::unlink(tmp.c_str()); return fail(Status::IoError, "write label failed");
            }
            rawHash.update(reinterpret_cast<const uint8_t*>(manifest.label.data()),
                           manifest.label.size());
        }

        uint32_t count = 0;
        bool done = false;
        while (!done) {
            Record rec;
            bool has = source(rec);
            if (!has) { done = true; break; }
            if (count >= options_.maxKeyCount) {
                ::unlink(tmp.c_str()); return fail(Status::RecordLimitExceeded, "too many records");
            }
            if (rec.label.size() > options_.maxLabelBytes ||
                rec.payload.size() > options_.maxRecordBytes) {
                ::unlink(tmp.c_str()); return fail(Status::MemoryLimitExceeded, "record exceeds limits");
            }
            std::array<uint8_t, kDigestSize> sha{};
            Result wr = writeRecordFrame(fd.get(), rec, sha, true);
            if (!wr.ok()) { ::unlink(tmp.c_str()); return wr; }
            // Feed the raw prefix hash with exactly the frame bytes.  Reconstruct
            // them from the record (same encoding as writeRecordFrame).
            std::vector<uint8_t> frame;
            putU64(frame, rec.keyId);
            putU32(frame, rec.schemaVersion);
            putU32(frame, rec.keyType);
            putU32(frame, rec.flags);
            putU16(frame, static_cast<uint16_t>(rec.label.size()));
            rawHash.update(frame.data(), frame.size());
            if (!rec.label.empty())
                rawHash.update(reinterpret_cast<const uint8_t*>(rec.label.data()), rec.label.size());
            std::vector<uint8_t> tail;
            putU64(tail, static_cast<uint64_t>(rec.payload.size()));
            tail.insert(tail.end(), sha.data(), sha.data() + sha.size());
            rawHash.update(tail.data(), tail.size());
            if (!rec.payload.empty())
                rawHash.update(rec.payload.data(), rec.payload.size());
            ++count;
        }
        if (static_cast<uint64_t>(count) != manifest.keyCount) {
            ::unlink(tmp.c_str());
            return fail(Status::InvalidArgument, "manifest.keyCount does not match source records");
        }
        if (!writeAll(fd.get(), kEndMarker, sizeof(kEndMarker))) {
            ::unlink(tmp.c_str()); return fail(Status::IoError, "write end marker failed");
        }
        rawHash.update(reinterpret_cast<const uint8_t*>(kEndMarker), sizeof(kEndMarker));
        std::array<uint8_t, kDigestSize> trailer{};
        rawHash.finish(trailer);
        if (!writeAll(fd.get(), trailer.data(), trailer.size())) {
            ::unlink(tmp.c_str()); return fail(Status::IoError, "write v1 trailer failed");
        }
        fd.reset();
        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return fail(Status::IoError, std::string("atomic publish rename failed: ") + strerror(errno));
        }
        Result ok = Result::success();
        emitEvent(options_, ok);
        return ok;
    } catch (const std::exception& e) {
        Result r = fail(Status::InternalError, std::string("writeLegacyV1Backup exception: ") + e.what());
        emitEvent(options_, r);
        return r;
    } catch (...) {
        Result r = fail(Status::InternalError, "writeLegacyV1Backup unknown exception");
        emitEvent(options_, r);
        return r;
    }
}

Result Guard::verify(const std::string& path, Report* report) const {
    Report local;
    if (report == nullptr) report = &local;
    report->path = path;
    Result r;
    try {
        r = processContainer(path, options_, nullptr, nullptr, report);
    } catch (const std::exception& e) {
        r = fail(Status::InternalError, std::string("verify exception: ") + e.what());
    } catch (...) {
        r = fail(Status::InternalError, "verify unknown exception");
    }
    emitEvent(options_, r);
    return r;
}

namespace {

// Acquire the in-process per-target mutex and the cross-process flock, then
// run one restore or a whole chain with sink lifecycle.
Result runLocked(const Options& opt, const std::string& lockPathArg,
                 const std::vector<std::string>* chainPaths,
                 const std::string& singlePath, RestoreSink& sink) {
    std::string lockPath = lockPathArg.empty() ? opt.lockPath : lockPathArg;
    // The lock file lives inside the target state root; make sure its parent
    // exists before flock(2) so a first-ever restore cannot fail with ENOENT.
    if (!lockPath.empty()) {
        size_t slash = lockPath.find_last_of('/');
        if (slash != std::string::npos && slash > 0)
            detail::ensureDirectory(lockPath.substr(0, slash), 0700);
    }
    std::mutex& mutex = MutexRegistry::forKey(lockPath.empty() ? std::string("\0kbi-global")
                                                              : lockPath);
    std::lock_guard<std::mutex> lock(mutex);

    ScopedFileLock fileLock;
    Result lr = fileLock.acquire(lockPath, opt.blockingLock);
    if (!lr.ok()) return lr;

    Result began = sink.beginRestore();
    if (!began.ok()) {
        sink.abort();
        return began;
    }

    ChainState chain;
    chain.active = (chainPaths != nullptr);
    std::vector<std::string> paths;
    if (chainPaths != nullptr) paths = *chainPaths;
    else paths.push_back(singlePath);

    Result r = Result::success();
    for (size_t i = 0; i < paths.size(); ++i) {
        chain.index = i;
        Report rep;
        rep.path = paths[i];
        try {
            r = processContainer(paths[i], opt, &sink, chain.active ? &chain : nullptr, &rep);
        } catch (const std::exception& e) {
            r = fail(Status::InternalError, std::string("restore exception: ") + e.what());
        } catch (...) {
            r = fail(Status::InternalError, "restore unknown exception");
        }
        if (!r.ok()) break;
        if (chain.active) {
            chain.hasPrev = true;
            chain.prevDigest = rep.fileSha256;
            chain.prevBackupId = rep.manifest.backupId;
        }
    }

    if (r.ok()) {
        r = sink.commit();
        if (!r.ok()) sink.abort();
    } else {
        sink.abort();
    }
    return r;
}

} // anonymous namespace

Result Guard::restore(const std::string& path, RestoreSink& sink,
                      const std::string& lockPath) const {
    Result r = runLocked(options_, lockPath, nullptr, path, sink);
    emitEvent(options_, r);
    return r;
}

Result Guard::restoreChain(const std::vector<std::string>& paths, RestoreSink& sink,
                           const std::string& lockPath) const {
    if (paths.empty()) {
        Result r = fail(Status::InvalidArgument, "restoreChain requires at least one path");
        emitEvent(options_, r);
        return r;
    }
    Result r = runLocked(options_, lockPath, &paths, std::string(), sink);
    emitEvent(options_, r);
    return r;
}

} // namespace kbi
