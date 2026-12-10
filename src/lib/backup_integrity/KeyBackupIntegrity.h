/*
 * KeyBackupIntegrity.h - backup/restore integrity verification for the
 * SoftHSM key module.
 *
 * The component is a self-contained C++11 library that the key service can
 * call directly.  It provides:
 *
 *   - authenticated, streaming backup containers (v2) with per-key
 *     SHA-256 records and an HMAC-SHA-256 (or unkeyed SHA-256) manifest
 *     tag;
 *   - a legacy, unauthenticated v1 container reader/writer for cross-version
 *     backups produced by older key-service releases;
 *   - full and incremental chains (a later incremental binds to the digest
 *     of the preceding container);
 *   - bounded, streaming parsing with hard memory/record limits;
 *   - verification before commit and a transactional directory sink that
 *     publishes a complete release through an atomic symlink swap, guarded
 *     by an in-process mutex and a cross-process flock;
 *   - structured, observable rejection codes for every malformed, truncated
 *     or forged input.
 *
 * The core library has no dependency on OpenSSL/Botan: SHA-256 and HMAC are
 * implemented in BackupCrypto.h.  The optional OpenSSL key-pair scenarios
 * in test/ exercise real key usability after restore.
 */
#ifndef KBI_KEY_BACKUP_INTEGRITY_H
#define KBI_KEY_BACKUP_INTEGRITY_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace kbi {

// Stable, observable result codes.  Callers MUST branch on these instead of
// relying on exception text; every rejection is reported through Result and
// optionally through Options::eventSink.
enum class Status : int {
    Ok = 0,
    InvalidArgument,
    IoError,
    TruncatedBackup,
    BadMagic,
    UnsupportedVersion,
    MalformedBackup,
    ChecksumMismatch,
    AuthenticationFailed,
    MemoryLimitExceeded,
    RecordLimitExceeded,
    LockBusy,
    CallbackFailed,
    InternalError
};

const char* statusToString(Status status);

struct Result {
    Status status = Status::Ok;
    std::string detail;

    Result() = default;
    Result(Status statusIn, std::string detailIn = std::string())
        : status(statusIn), detail(std::move(detailIn)) {}

    bool ok() const { return status == Status::Ok; }

    static Result success() { return Result(); }
    static Result failure(Status status, const std::string& detail) {
        return Result(status, detail);
    }
};

enum class BackupKind : uint8_t {
    Full = 1,
    Incremental = 2
};

enum RecordFlags : uint32_t {
    RecordFlagNone = 0,
    // Tombstone: the key identified by keyId was deleted in this backup.
    RecordFlagDeleted = 1u << 0
};

constexpr uint32_t kCurrentContainerVersion = 2;
constexpr uint32_t kLegacyContainerVersion = 1;
constexpr uint32_t kMinimumSchemaVersion = 1;
constexpr uint32_t kCurrentSchemaVersion = 2;
constexpr size_t kDigestSize = 32;
constexpr size_t kDefaultChunkSize = 64u * 1024u;
// Hard budget for component-owned live buffers during one operation.  The
// streaming I/O block and one record payload are charged against it.
constexpr size_t kDefaultMaxMemoryBytes = 32u * 1024u * 1024u;
constexpr size_t kDefaultMaxRecordBytes = 16u * 1024u * 1024u;
constexpr size_t kDefaultMaxManifestBytes = 8u * 1024u * 1024u;
constexpr size_t kDefaultMaxRecordHeaderBytes = 4096u;
constexpr size_t kDefaultMaxLabelBytes = 512u;
constexpr size_t kDefaultMaxIdBytes = 256u;
constexpr uint64_t kDefaultMaxKeyCount = 1000000u;

struct Manifest {
    uint32_t containerVersion = kCurrentContainerVersion;
    // Schema version of the key blobs carried by the records (the key
    // service may migrate older schema versions through a RestoreSink/probe).
    uint32_t schemaVersion = kCurrentSchemaVersion;
    BackupKind kind = BackupKind::Full;
    std::string backupId;
    std::string baseBackupId;
    // For an incremental backup: Report::fileSha256 of the preceding
    // container in the chain.
    std::vector<uint8_t> baseDigest;
    uint64_t keyCount = 0;
    uint64_t createdAtUnixSeconds = 0;
    std::string serviceVersion;
    std::string label;
};

struct Record {
    uint64_t keyId = 0;
    uint32_t schemaVersion = kCurrentSchemaVersion;
    uint32_t keyType = 0;
    uint32_t flags = RecordFlagNone;
    std::string label;
    std::vector<uint8_t> payload;
};

// Non-owning view handed to RestoreSink::acceptRecord.  The pointed-to bytes
// remain valid only for the duration of the call.
struct RecordView {
    uint64_t keyId = 0;
    uint32_t schemaVersion = kCurrentSchemaVersion;
    uint32_t keyType = 0;
    uint32_t flags = RecordFlagNone;
    std::string label;
    const uint8_t* payload = nullptr;
    size_t payloadSize = 0;
};

// Pull-style source for writeBackup: return true and fill record for each
// key, then return false to signal end of input.
using RecordSource = std::function<bool(Record& record)>;

// Semantic key usability probe.  The key service implements this to parse
// the restored key blob and confirm the key pair is usable (e.g. an RSA/EC
// private key can be parsed and used).  A non-Ok result aborts the restore.
using KeyProbe = std::function<Result(const RecordView& record)>;

// Observability sink: invoked for every terminal operation result.  The
// code is the static_cast<int>(Status).  May be empty.
using EventSink = std::function<void(int code, const std::string& detail)>;

// The key service implements this interface to place verified records into
// its own key store.  All records are verified before commit(); a failed
// restore must leave the previously published state untouched.
class RestoreSink {
public:
    virtual ~RestoreSink();

    // Called once before any container in a restore/chain operation.
    virtual Result beginRestore() { return Result::success(); }
    // Called after a container manifest has been authenticated and parsed,
    // before its records are streamed.  Called once per container in a chain.
    virtual Result beginBackup(const Manifest& manifest) {
        (void)manifest;
        return Result::success();
    }
    virtual Result acceptRecord(const RecordView& record) = 0;
    // Publish the complete transaction.  Only called when every record and
    // every probe succeeded.
    virtual Result commit() = 0;
    // Discard all private staging state.  Must be noexcept and never throw.
    virtual void abort() noexcept = 0;
};

struct Options {
    // When non-empty, v2 backups use HMAC-SHA-256 chain authentication.
    // When empty, v2 uses an unkeyed SHA-256 chain: integrity detection
    // works, but an attacker who can rewrite the whole backup can recompute
    // every tag.  Production key services MUST supply a key managed by the
    // key service (e.g. derived from the token master key).
    std::vector<uint8_t> integrityKey;

    size_t ioChunkSize = kDefaultChunkSize;
    // Hard ceiling on component-owned live bytes for one operation.  Any
    // allocation reservation beyond it fails with MemoryLimitExceeded.
    size_t maxMemoryBytes = kDefaultMaxMemoryBytes;
    size_t maxRecordBytes = kDefaultMaxRecordBytes;
    size_t maxManifestBytes = kDefaultMaxManifestBytes;
    size_t maxRecordHeaderBytes = kDefaultMaxRecordHeaderBytes;
    size_t maxLabelBytes = kDefaultMaxLabelBytes;
    size_t maxIdBytes = kDefaultMaxIdBytes;
    uint64_t maxKeyCount = kDefaultMaxKeyCount;

    // true: block until the target lock is acquired; false: fail immediately
    // with Status::LockBusy when another restorer holds it.
    bool blockingLock = true;

    // Shared target lock path.  Callers restoring different backup chains
    // into one key-service state directory must use the same path (typically
    // <stateRoot>/.kbi-restore.lock).  When empty, only the in-process
    // mutex is used.
    std::string lockPath;

    EventSink eventSink;
};

struct Report {
    std::string path;
    Manifest manifest;
    uint64_t recordCount = 0;
    uint64_t bytesRead = 0;
    // For v2 containers this is the verified container authentication tag
    // and is the value that must be placed in a later incremental
    // manifest's baseDigest.  For legacy v1 containers it is the raw
    // SHA-256 of the file.
    std::array<uint8_t, kDigestSize> fileSha256{};
    bool keyedAuthentication = false;
    // Peak component-owned live bytes charged against Options::maxMemoryBytes.
    uint64_t peakMemoryBytes = 0;
};

class Guard {
public:
    explicit Guard(Options options = Options());

    const Options& options() const { return options_; }

    // Writes an atomic, authenticated v2 backup.  manifest.keyCount must equal
    // the number of records produced by source.  On success, fileDigest
    // receives the container chain digest used to bind a later incremental
    // backup (may be nullptr).
    Result writeBackup(const std::string& path,
                       const Manifest& manifest,
                       RecordSource source,
                       std::array<uint8_t, kDigestSize>* fileDigest = nullptr) const;

    // Compatibility writer for the unauthenticated v1 layout used by older
    // key-service releases.
    Result writeLegacyV1Backup(const std::string& path,
                               const Manifest& manifest,
                               RecordSource source) const;

    // Authenticate and fully check a backup without modifying any target.
    Result verify(const std::string& path, Report* report = nullptr) const;

    // Verify and restore one backup through sink.  lockPath overrides
    // Options::lockPath when non-empty.
    Result restore(const std::string& path,
                   RestoreSink& sink,
                   const std::string& lockPath = std::string()) const;

    // Paths are ordered from the full base to later incremental backups.
    // Mixed v1/v2 containers are accepted; each incremental base digest is
    // checked against the preceding container's digest.  The sink sees one
    // beginRestore/commit transaction covering the whole chain.
    Result restoreChain(const std::vector<std::string>& paths,
                        RestoreSink& sink,
                        const std::string& lockPath = std::string()) const;

private:
    Options options_;
};

// Reference transactional file sink.  It stages all records in a private
// release directory inside stateRoot, optionally probes every key before
// accepting it, and publishes the complete release through an atomic
// "current" symlink swap.  Failed restores remove their staging directory
// and never replace the published current release.  A flock on
// <stateRoot>/.kbi-restore.lock plus a process mutex serializes concurrent
// restorers (threads and processes/nodes sharing the filesystem).
class DirectoryRestoreSink : public RestoreSink {
public:
    explicit DirectoryRestoreSink(std::string stateRoot, KeyProbe probe = KeyProbe());
    ~DirectoryRestoreSink() override;

    Result beginRestore() override;
    Result beginBackup(const Manifest& manifest) override;
    Result acceptRecord(const RecordView& record) override;
    Result commit() override;
    void abort() noexcept override;

    // Canonical lock path for this state root; pass it to Guard::restore.
    std::string lockPath() const;
    // <stateRoot>/current
    std::string currentPath() const;
    // Resolved path of the currently published release directory.
    std::string publishedReleasePath() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kbi

#endif // KBI_KEY_BACKUP_INTEGRITY_H
