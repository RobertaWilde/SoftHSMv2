/*
 * kbi_tool.cpp - command line front-end for KeyBackupIntegrity.
 *
 * Subcommands:
 *   verify      <backup.kbi> [--key-hex H]
 *   restore     <backup.kbi> --state-root DIR [--key-hex H] [--lock PATH]
 *   chain       <base.kbi> <inc.kbi> [inc2.kbi ...] --state-root DIR [--key-hex H]
 *   backup-dir  <key-dir> <out.kbi> [--key-hex H] [--id ID] [--label L]
 *   backup-v1   <key-dir> <out.kbi> [--id ID] [--label L]
 *
 * Exit codes: 0 success; 2 usage error; 1 verification/restore rejection.
 */
#include "KeyBackupIntegrity.h"
#include "BackupCrypto.h"

#include <dirent.h>
#include <algorithm>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace kbi;
using kbi::detail::fromHex;
using kbi::detail::fnv1a64;

namespace {

void usage() {
    std::cout <<
        "Usage:\n"
        "  kbi_tool verify <backup.kbi> [--key-hex <hex>]\n"
        "  kbi_tool restore <backup.kbi> --state-root <dir> [--key-hex <hex>] [--lock <path>]\n"
        "  kbi_tool chain <base.kbi> <inc.kbi> [inc... ] --state-root <dir> [--key-hex <hex>]\n"
        "  kbi_tool backup-dir <key-dir> <out.kbi> [--key-hex <hex>] [--id <id>] [--label <label>]\n"
        "  kbi_tool backup-v1 <key-dir> <out.kbi> [--id <id>] [--label <label>]\n";
}

struct Args {
    std::vector<std::string> positional;
    std::string keyHex;
    std::string stateRoot;
    std::string lockPath;
    std::string id;
    std::string label;
};

bool parseArgs(int argc, char** argv, Args& a) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) { std::cerr << "missing value for " << arg << "\n"; return false; }
            dst = argv[++i];
            return true;
        };
        if (arg == "--key-hex") { if (!need(a.keyHex)) return false; }
        else if (arg == "--state-root") { if (!need(a.stateRoot)) return false; }
        else if (arg == "--lock") { if (!need(a.lockPath)) return false; }
        else if (arg == "--id") { if (!need(a.id)) return false; }
        else if (arg == "--label") { if (!need(a.label)) return false; }
        else if (arg.rfind("--", 0) == 0) {
            std::cerr << "unknown option " << arg << "\n"; return false;
        } else {
            a.positional.push_back(arg);
        }
    }
    return true;
}

Options makeOptions(const Args& a) {
    Options opt;
    if (!a.keyHex.empty()) {
        if (!fromHex(a.keyHex, opt.integrityKey)) {
            std::cerr << "error: --key-hex is not valid hex\n";
            std::exit(2);
        }
    }
    if (!a.lockPath.empty()) opt.lockPath = a.lockPath;
    opt.eventSink = [](int code, const std::string& detail) {
        if (code != static_cast<int>(Status::Ok))
            std::cerr << "event[" << statusToString(static_cast<Status>(code))
                      << "] " << detail << "\n";
    };
    return opt;
}

bool readFileBytes(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    if (size != 0 && !in.read(reinterpret_cast<char*>(out.data()), size)) return false;
    return true;
}

void walkFiles(const std::string& dir, const std::string& prefix,
               std::vector<std::pair<std::string, std::string>>& files) {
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
        if (S_ISDIR(st.st_mode)) walkFiles(full, rel, files);
        else if (S_ISREG(st.st_mode)) files.push_back(std::make_pair(rel, full));
    }
    ::closedir(d);
}

int cmdVerify(const Args& a) {
    if (a.positional.size() != 1) { usage(); return 2; }
    Guard guard(makeOptions(a));
    Report report;
    Result r = guard.verify(a.positional[0], &report);
    if (!r.ok()) {
        std::cerr << "VERIFY_REJECTED " << statusToString(r.status) << ": " << r.detail << "\n";
        return 1;
    }
    std::cout << "VERIFY_OK records=" << report.recordCount
              << " bytes=" << report.bytesRead
              << " keyed=" << (report.keyedAuthentication ? "yes" : "no")
              << " version=" << report.manifest.containerVersion
              << " digest=" << kbi::detail::toHex(report.fileSha256.data(), 32) << "\n";
    return 0;
}

int cmdRestore(const Args& a) {
    if (a.positional.size() != 1 || a.stateRoot.empty()) { usage(); return 2; }
    Options opt = makeOptions(a);
    Guard guard(opt);
    DirectoryRestoreSink sink(a.stateRoot);
    std::string lock = a.lockPath.empty() ? sink.lockPath() : a.lockPath;
    Result r = guard.restore(a.positional[0], sink, lock);
    if (!r.ok()) {
        std::cerr << "RESTORE_REJECTED " << statusToString(r.status) << ": " << r.detail << "\n";
        return 1;
    }
    std::cout << "RESTORE_OK current=" << sink.currentPath()
              << " release=" << sink.publishedReleasePath() << "\n";
    return 0;
}

int cmdChain(const Args& a) {
    if (a.positional.size() < 2 || a.stateRoot.empty()) { usage(); return 2; }
    Options opt = makeOptions(a);
    Guard guard(opt);
    DirectoryRestoreSink sink(a.stateRoot);
    std::string lock = a.lockPath.empty() ? sink.lockPath() : a.lockPath;
    Result r = guard.restoreChain(a.positional, sink, lock);
    if (!r.ok()) {
        std::cerr << "CHAIN_REJECTED " << statusToString(r.status) << ": " << r.detail << "\n";
        return 1;
    }
    std::cout << "CHAIN_OK members=" << a.positional.size()
              << " current=" << sink.currentPath() << "\n";
    return 0;
}

int cmdBackupDir(const Args& a, bool legacy) {
    if (a.positional.size() != 2) { usage(); return 2; }
    const std::string& keyDir = a.positional[0];
    const std::string& outPath = a.positional[1];
    std::vector<std::pair<std::string, std::string>> files;
    walkFiles(keyDir, std::string(), files);
    std::sort(files.begin(), files.end());

    Options opt = makeOptions(a);
    Guard guard(opt);
    Manifest manifest;
    manifest.kind = BackupKind::Full;
    manifest.backupId = a.id.empty() ? ("dir-" + kbi::detail::makeRandomSuffix()) : a.id;
    manifest.label = a.label;
    manifest.serviceVersion = "kbi-tool/1";
    manifest.keyCount = files.size();

    size_t index = 0;
    std::vector<std::pair<std::string, std::string>> captured = files;
    RecordSource source = [&](Record& rec) -> bool {
        if (index >= captured.size()) return false;
        const auto& entry = captured[index++];
        if (!readFileBytes(entry.second, rec.payload)) return false;
        rec.keyId = fnv1a64(entry.first);
        rec.label = entry.first;
        rec.schemaVersion = kCurrentSchemaVersion;
        rec.keyType = 0;
        rec.flags = RecordFlagNone;
        return true;
    };

    Result r = legacy ? guard.writeLegacyV1Backup(outPath, manifest, source)
                      : guard.writeBackup(outPath, manifest, source);
    if (!r.ok()) {
        std::cerr << "BACKUP_FAILED " << statusToString(r.status) << ": " << r.detail << "\n";
        return 1;
    }
    std::cout << "BACKUP_OK records=" << files.size() << " path=" << outPath
              << (legacy ? " format=v1" : " format=v2") << "\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 2; }
    std::string cmd = argv[1];
    Args args;
    if (!parseArgs(argc - 1, argv + 1, args)) return 2;
    if (cmd == "verify") return cmdVerify(args);
    if (cmd == "restore") return cmdRestore(args);
    if (cmd == "chain") return cmdChain(args);
    if (cmd == "backup-dir") return cmdBackupDir(args, false);
    if (cmd == "backup-v1") return cmdBackupDir(args, true);
    std::cerr << "unknown subcommand: " << cmd << "\n";
    usage();
    return 2;
}
