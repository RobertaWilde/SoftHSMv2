/*
 * softhsm_token_example.cpp - how the SoftHSM key service calls the
 * KeyBackupIntegrity component against an ObjectStore token directory.
 *
 * The file-object backend stores each key/object as one file under the
 * token directory (see src/lib/object_store/ObjectFile.cpp).  This example
 * walks such a directory, maps each object file to a stable numeric key id
 * (FNV-1a of the relative path; the real service should instead use its
 * object UUID/handle mapping), writes an authenticated v2 backup, verifies
 * it, and restores it into a state root with the transactional sink.
 *
 * Build (standalone):
 *   g++ -std=c++11 -I.. examples/softhsm_token_example.cpp \
 *       ../KeyBackupIntegrity.cpp ../DirectoryRestoreSink.cpp -lpthread -o /tmp/kbi-example
 *
 * The SQLite (DBToken) backend should back up the database file with the
 * same Guard API (one record per database snapshot/table export) or use the
 * service's own logical export as record payloads.
 */
#include "../KeyBackupIntegrity.h"
#include "../BackupCrypto.h"

#include <dirent.h>
#include <sys/stat.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

using namespace kbi;
using kbi::detail::fnv1a64;

static void walk(const std::string& dir, const std::string& prefix,
                 std::vector<std::pair<std::string, std::string> >& files) {
    DIR* d = ::opendir(dir.c_str());
    if (d == nullptr) return;
    struct dirent* e;
    while ((e = ::readdir(d)) != nullptr) {
        std::string name = e->d_name;
        if (name == "." || name == "..") continue;
        std::string full = dir + "/" + name;
        std::string rel = prefix.empty() ? name : prefix + "/" + name;
        struct stat st;
        if (::stat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) walk(full, rel, files);
        else if (S_ISREG(st.st_mode)) files.push_back(std::make_pair(rel, full));
    }
    ::closedir(d);
}

static std::vector<uint8_t> readAll(const std::string& path) {
    std::ifstream in(path.c_str(), std::ios::binary);
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    return data;
}

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: " << argv[0]
                  << " <token-object-dir> <backup.kbi> <restore-state-root>\n";
        return 2;
    }
    std::string tokenDir = argv[1];
    std::string backupPath = argv[2];
    std::string stateRoot = argv[3];

    std::vector<std::pair<std::string, std::string> > files;
    walk(tokenDir, std::string(), files);
    std::sort(files.begin(), files.end());
    if (files.empty()) {
        std::cerr << "no object files found under " << tokenDir << "\n";
        return 2;
    }

    // Production: load the HMAC key from the token master key / KEK.
    Options options;
    options.integrityKey = std::vector<uint8_t>(32, 0x42);
    options.eventSink = [](int code, const std::string& detail) {
        if (code != static_cast<int>(Status::Ok))
            std::cerr << "integrity event " << statusToString(static_cast<Status>(code))
                      << ": " << detail << "\n";
    };
    Guard guard(options);

    Manifest manifest;
    manifest.kind = BackupKind::Full;
    manifest.backupId = "softhsm-token-backup";
    manifest.serviceVersion = "SoftHSM";
    manifest.label = tokenDir;
    manifest.keyCount = files.size();

    size_t index = 0;
    RecordSource source = [&](Record& record) -> bool {
        if (index >= files.size()) return false;
        const std::pair<std::string, std::string>& entry = files[index++];
        record.keyId = fnv1a64(entry.first);
        record.label = entry.first;
        record.schemaVersion = kCurrentSchemaVersion;
        record.keyType = 0; // opaque object blob; the service parses it
        record.payload = readAll(entry.second);
        return true;
    };

    Result backedUp = guard.writeBackup(backupPath, manifest, source);
    if (!backedUp.ok()) {
        std::cerr << "backup failed: " << backedUp.detail << "\n";
        return 1;
    }

    Report report;
    Result verified = guard.verify(backupPath, &report);
    if (!verified.ok()) {
        std::cerr << "post-backup verify failed: " << verified.detail << "\n";
        return 1;
    }

    DirectoryRestoreSink sink(stateRoot);
    Result restored = guard.restore(backupPath, sink, sink.lockPath());
    if (!restored.ok()) {
        std::cerr << "restore failed (previous state untouched): " << restored.detail << "\n";
        return 1;
    }

    std::cout << "backup/restore OK: " << report.recordCount << " objects, "
              << "published at " << sink.currentPath() << "\n";
    return 0;
}
