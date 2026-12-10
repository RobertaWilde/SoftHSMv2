/*
 * DirectoryRestoreSink.cpp - reference transactional key-directory sink.
 *
 * All verified records are materialised inside a private staging release
 * directory.  commit() publishes the whole release with a single atomic
 * symlink rename ("current" -> releases/<id>), so concurrent readers of the
 * key state root observe either the previous complete release or the new
 * complete release - never a partially restored tree.  Guard holds the
 * per-target mutex and flock for the whole begin/commit window, which
 * serialises threads, processes and nodes sharing the filesystem.
 */
#include "KeyBackupIntegrity.h"
#include "BackupCrypto.h"

#include <dirent.h>
#include <cstdio>
#include <cstring>
#include <string>

namespace kbi {

namespace {
using namespace kbi::detail;

std::string sanitizeName(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        unsigned char uc = static_cast<unsigned char>(c);
        if ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
            (uc >= '0' && uc <= '9') || c == '-' || c == '_' || c == '.') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty()) out = "backup";
    if (out.size() > 120) out.resize(120);
    return out;
}

bool writeStringFile(const std::string& path, const std::string& content) {
    ScopedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    if (!fd.valid()) return false;
    if (!content.empty() && !writeAll(fd.get(), content.data(), content.size())) return false;
    if (::fsync(fd.get()) != 0) return false;
    return true;
}

} // anonymous namespace

struct DirectoryRestoreSink::Impl {
    std::string stateRoot;
    KeyProbe probe;
    std::string stagingDir;
    std::string keysDir;
    std::string manifestsDir;
    std::string indexLines;
    uint64_t accepted = 0;
    uint64_t deleted = 0;
    uint32_t backupIndex = 0;
    bool committed = false;
};

DirectoryRestoreSink::DirectoryRestoreSink(std::string stateRoot, KeyProbe probe)
    : impl_(new Impl) {
    impl_->stateRoot = std::move(stateRoot);
    impl_->probe = std::move(probe);
}

DirectoryRestoreSink::~DirectoryRestoreSink() {
    if (impl_ && !impl_->committed) {
        try { abort(); } catch (...) { /* destructor must not throw */ }
    }
}

std::string DirectoryRestoreSink::lockPath() const {
    return impl_->stateRoot + "/.kbi-restore.lock";
}

std::string DirectoryRestoreSink::currentPath() const {
    return impl_->stateRoot + "/current";
}

std::string DirectoryRestoreSink::publishedReleasePath() const {
    std::string target = readLinkTarget(currentPath());
    if (target.empty()) return std::string();
    if (!target.empty() && target[0] == '/') return target;
    return impl_->stateRoot + "/" + target;
}

Result DirectoryRestoreSink::beginRestore() {
    try {
        if (!ensureDirectory(impl_->stateRoot, 0700))
            return Result::failure(Status::IoError,
                                   "cannot create state root: " + impl_->stateRoot);
        std::string releases = impl_->stateRoot + "/releases";
        if (!ensureDirectory(releases, 0700))
            return Result::failure(Status::IoError, "cannot create releases directory");

        // Under the target lock any leftover staging directory belongs to a
        // crashed earlier attempt; remove it before creating our own.
        DIR* dir = ::opendir(releases.c_str());
        if (dir != nullptr) {
            struct dirent* entry;
            while ((entry = ::readdir(dir)) != nullptr) {
                std::string name = entry->d_name;
                if (name.rfind(".staging-", 0) == 0) {
                    removeAll(releases + "/" + name);
                }
            }
            ::closedir(dir);
        }

        std::string suffix = makeRandomSuffix();
        impl_->stagingDir = releases + "/.staging-" +
                            std::to_string(static_cast<long long>(::getpid())) +
                            "-" + suffix;
        impl_->keysDir = impl_->stagingDir + "/keys";
        impl_->manifestsDir = impl_->stagingDir + "/manifests";
        if (!ensureDirectory(impl_->keysDir, 0700) ||
            !ensureDirectory(impl_->manifestsDir, 0700)) {
            removeAll(impl_->stagingDir);
            impl_->stagingDir.clear();
            return Result::failure(Status::IoError, "cannot create staging directories");
        }
        impl_->indexLines.clear();
        impl_->accepted = 0;
        impl_->deleted = 0;
        impl_->backupIndex = 0;
        impl_->committed = false;
        return Result::success();
    } catch (const std::exception& e) {
        return Result::failure(Status::InternalError,
                               std::string("beginRestore failed: ") + e.what());
    }
}

Result DirectoryRestoreSink::beginBackup(const Manifest& manifest) {
    try {
        ++impl_->backupIndex;
        std::string name = std::to_string(impl_->backupIndex) + "-" +
                           sanitizeName(manifest.backupId.empty() ? "backup"
                                                                   : manifest.backupId);
        std::string summary;
        summary += "backupId: " + manifest.backupId + "\n";
        summary += "baseBackupId: " + manifest.baseBackupId + "\n";
        summary += "kind: " + std::to_string(static_cast<int>(manifest.kind)) + "\n";
        summary += "containerVersion: " + std::to_string(manifest.containerVersion) + "\n";
        summary += "schemaVersion: " + std::to_string(manifest.schemaVersion) + "\n";
        summary += "keyCount: " + std::to_string(manifest.keyCount) + "\n";
        summary += "createdAt: " + std::to_string(manifest.createdAtUnixSeconds) + "\n";
        summary += "serviceVersion: " + manifest.serviceVersion + "\n";
        summary += "label: " + manifest.label + "\n";
        if (manifest.baseDigest.size() == 32)
            summary += "baseDigest: " + toHex(manifest.baseDigest.data(), 32) + "\n";
        writeStringFile(impl_->manifestsDir + "/" + name + ".txt", summary);
        return Result::success();
    } catch (const std::exception& e) {
        return Result::failure(Status::InternalError,
                               std::string("beginBackup failed: ") + e.what());
    }
}

Result DirectoryRestoreSink::acceptRecord(const RecordView& record) {
    try {
        if (impl_->stagingDir.empty())
            return Result::failure(Status::InternalError, "acceptRecord before beginRestore");

        std::string keyFileName = std::to_string(record.keyId) + ".bin";
        std::string finalPath = impl_->keysDir + "/" + keyFileName;

        if ((record.flags & RecordFlagDeleted) != 0) {
            if (::unlink(finalPath.c_str()) != 0 && errno != ENOENT)
                return Result::failure(Status::IoError,
                                       std::string("delete staged key failed: ") + strerror(errno));
            ++impl_->deleted;
            return Result::success();
        }

        if (impl_->probe) {
            Result probed = impl_->probe(record);
            if (!probed.ok()) return probed;
        }

        // The staging release is private and unpublished until commit() swaps
        // the "current" symlink, so records can be written in place; a crash
        // leaves a staging directory that beginRestore sweeps under the lock.
        ScopedFd fd(::open(finalPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        if (!fd.valid())
            return Result::failure(Status::IoError,
                                   std::string("cannot stage key ") + keyFileName + ": " +
                                   strerror(errno));
        if (record.payloadSize != 0 &&
            !writeAll(fd.get(), record.payload, record.payloadSize)) {
            int err = errno;
            fd.reset();
            return Result::failure(Status::IoError,
                                   std::string("write staged key failed: ") + strerror(err));
        }
        fd.reset();

        impl_->indexLines += std::to_string(record.keyId);
        impl_->indexLines += '\t';
        impl_->indexLines += std::to_string(record.schemaVersion);
        impl_->indexLines += '\t';
        impl_->indexLines += std::to_string(record.keyType);
        impl_->indexLines += '\t';
        impl_->indexLines += std::to_string(record.flags);
        impl_->indexLines += '\t';
        impl_->indexLines += record.label;
        impl_->indexLines += '\t';
        impl_->indexLines += std::to_string(record.payloadSize);
        impl_->indexLines += '\n';
        ++impl_->accepted;
        return Result::success();
    } catch (const std::exception& e) {
        return Result::failure(Status::InternalError,
                               std::string("acceptRecord failed: ") + e.what());
    }
}

Result DirectoryRestoreSink::commit() {
    try {
        if (impl_->stagingDir.empty())
            return Result::failure(Status::InternalError, "commit without staging");

        std::string index = "keyId\tschemaVersion\tkeyType\tflags\tlabel\tpayloadSize\n";
        index += impl_->indexLines;
        if (!writeStringFile(impl_->stagingDir + "/INDEX.tsv", index))
            return Result::failure(Status::IoError, "write release index failed");

        int dirFd = ::open(impl_->keysDir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirFd >= 0) { ::fsync(dirFd); ::close(dirFd); }
        dirFd = ::open(impl_->stagingDir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirFd >= 0) { ::fsync(dirFd); ::close(dirFd); }

        std::string releases = impl_->stateRoot + "/releases";
        std::string finalName = "release-" +
            std::to_string(static_cast<long long>(::getpid())) + "-" + makeRandomSuffix();
        std::string finalDir = releases + "/" + finalName;
        if (::rename(impl_->stagingDir.c_str(), finalDir.c_str()) != 0) {
            return Result::failure(Status::IoError,
                                  std::string("promote staging release failed: ") + strerror(errno));
        }
        impl_->stagingDir.clear(); // now lives at finalDir

        std::string previousTarget = readLinkTarget(currentPath());
        std::string tmpLink = impl_->stateRoot + "/current.new-" + makeRandomSuffix();
        if (!atomicSymlinkSwap(currentPath(), "releases/" + finalName, tmpLink)) {
            // Swap failed: publish the release as a standalone directory but
            // do not touch the previous current.  Report the failure.
            return Result::failure(Status::IoError, "atomic current symlink swap failed");
        }
        impl_->committed = true;

        // Best-effort retention: keep the new release and the previously
        // current one (rollback target); remove older releases.  Failures
        // here never invalidate the committed restore.
        std::string keptPrevious;
        if (previousTarget.rfind("releases/", 0) == 0)
            keptPrevious = previousTarget.substr(9);
        DIR* dir = ::opendir(releases.c_str());
        if (dir != nullptr) {
            struct dirent* entry;
            while ((entry = ::readdir(dir)) != nullptr) {
                std::string name = entry->d_name;
                if (name.rfind("release-", 0) != 0) continue;
                if (name == finalName || name == keptPrevious) continue;
                removeAll(releases + "/" + name);
            }
            ::closedir(dir);
        }
        return Result::success();
    } catch (const std::exception& e) {
        return Result::failure(Status::InternalError,
                               std::string("commit failed: ") + e.what());
    }
}

void DirectoryRestoreSink::abort() noexcept {
    try {
        if (impl_ && !impl_->committed && !impl_->stagingDir.empty()) {
            removeAll(impl_->stagingDir);
            impl_->stagingDir.clear();
        }
        if (impl_) impl_->committed = false;
    } catch (...) {
        // noexcept boundary: never let an exception escape abort().
    }
}

} // namespace kbi
