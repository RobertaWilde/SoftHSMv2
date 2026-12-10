/*
 * OpenSslKeyScenarios.cpp - prove that restored key pairs are actually
 * usable.  The integrity component itself is crypto-backend independent;
 * this test only uses OpenSSL to generate real RSA/EC key pairs, back up
 * their DER blobs through KBI, restore them, parse the restored keys and
 * perform a sign/verify roundtrip.  Without KBI_WITH_OPENSSL the TU is a
 * no-op skip so the core suite builds anywhere.
 */
#include "../KeyBackupIntegrity.h"
#include "TestFramework.h"

#include <unistd.h>

#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#if defined(KBI_WITH_OPENSSL)
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

namespace {

using namespace kbi;

struct KeyMapSink : RestoreSink {
    std::map<uint64_t, std::vector<uint8_t>> keys;
    Result beginRestore() override { return Result::success(); }
    Result beginBackup(const Manifest&) override { return Result::success(); }
    Result acceptRecord(const RecordView& v) override {
        keys[v.keyId] = std::vector<uint8_t>(v.payload, v.payload + v.payloadSize);
        return Result::success();
    }
    Result commit() override { return Result::success(); }
    void abort() noexcept override {}
};

bool generateKeyDer(int algorithmNid, int curveNid, std::vector<uint8_t>& der) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(algorithmNid, nullptr);
    if (ctx == nullptr) return false;
    if (EVP_PKEY_keygen_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return false; }
    if (curveNid != 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, curveNid) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0 || pkey == nullptr) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    EVP_PKEY_CTX_free(ctx);

    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == nullptr) { EVP_PKEY_free(pkey); return false; }
    int rc = i2d_PKCS8PrivateKey_bio(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    EVP_PKEY_free(pkey);
    if (rc != 1) { BIO_free(bio); return false; }
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || data == nullptr) { BIO_free(bio); return false; }
    der.assign(reinterpret_cast<uint8_t*>(data),
               reinterpret_cast<uint8_t*>(data) + len);
    BIO_free(bio);
    return true;
}

EVP_PKEY* parseKeyDer(const std::vector<uint8_t>& der) {
    BIO* bio = BIO_new_mem_buf(der.data(), static_cast<int>(der.size()));
    if (bio == nullptr) return nullptr;
    // d2i_PrivateKey_bio accepts both PKCS#1 and PKCS#8 DER; the
    // d2i_PKCS8PrivateKey_bio path is unreliable on some OpenSSL 3.5 builds.
    EVP_PKEY* pkey = d2i_PrivateKey_bio(bio, nullptr);
    BIO_free(bio);
    return pkey;
}

bool signVerifyRoundtrip(EVP_PKEY* pkey, const std::string& message) {
    EVP_MD_CTX* signCtx = EVP_MD_CTX_new();
    if (signCtx == nullptr) return false;
    bool ok = false;
    do {
        if (EVP_DigestSignInit(signCtx, nullptr, EVP_sha256(), nullptr, pkey) <= 0) break;
        size_t sigLen = 0;
        if (EVP_DigestSign(signCtx, nullptr, &sigLen,
                          reinterpret_cast<const unsigned char*>(message.data()),
                          message.size()) <= 0) break;
        std::vector<unsigned char> sig(sigLen);
        if (EVP_DigestSign(signCtx, sig.data(), &sigLen,
                           reinterpret_cast<const unsigned char*>(message.data()),
                           message.size()) <= 0) break;
        EVP_MD_CTX* verifyCtx = EVP_MD_CTX_new();
        if (verifyCtx == nullptr) break;
        bool verified = false;
        if (EVP_DigestVerifyInit(verifyCtx, nullptr, EVP_sha256(), nullptr, pkey) > 0) {
            int rc = EVP_DigestVerify(verifyCtx, sig.data(), sigLen,
                                     reinterpret_cast<const unsigned char*>(message.data()),
                                     message.size());
            verified = (rc == 1);
        }
        EVP_MD_CTX_free(verifyCtx);
        ok = verified;
    } while (false);
    EVP_MD_CTX_free(signCtx);
    return ok;
}

}  // namespace

bool runOpenSslKeyScenarios() {
    std::cout << "[test] OpenSSL real key-pair usability after restore\n";

    std::vector<uint8_t> rsaDer, ecDer;
    KBI_CHECK(generateKeyDer(EVP_PKEY_RSA, 0, rsaDer));
    KBI_CHECK(generateKeyDer(EVP_PKEY_EC, NID_X9_62_prime256v1, ecDer));
    if (rsaDer.empty() || ecDer.empty()) {
        std::cerr << "  failed to generate OpenSSL fixture keys\n";
        return false;
    }

    EVP_PKEY* rsaOriginal = parseKeyDer(rsaDer);
    EVP_PKEY* ecOriginal = parseKeyDer(ecDer);
    KBI_CHECK(rsaOriginal != nullptr);
    KBI_CHECK(ecOriginal != nullptr);
    const std::string message = "SoftHSM backup/restore integrity drill";
    if (rsaOriginal) KBI_CHECK(signVerifyRoundtrip(rsaOriginal, message));
    if (ecOriginal) KBI_CHECK(signVerifyRoundtrip(ecOriginal, message));

    char tmpl[] = "/tmp/kbi-ssl-XXXXXX";
    char* dir = ::mkdtemp(tmpl);
    KBI_CHECK(dir != nullptr);
    std::string root = dir ? dir : "/tmp/kbi-ssl-fallback";

    std::vector<Record> records;
    Record rsaRec;
    rsaRec.keyId = 1;
    rsaRec.schemaVersion = kCurrentSchemaVersion;
    rsaRec.keyType = 1;
    rsaRec.label = "rsa-2048";
    rsaRec.payload = rsaDer;
    records.push_back(rsaRec);

    Record ecRec;
    ecRec.keyId = 2;
    ecRec.schemaVersion = kCurrentSchemaVersion;
    ecRec.keyType = 2;
    ecRec.label = "ec-p256";
    ecRec.payload = ecDer;
    records.push_back(ecRec);

    // Cross-version blob: legacy schema-1 RSA wrapped with a version prefix.
    Record legacyRsa;
    legacyRsa.keyId = 3;
    legacyRsa.schemaVersion = kLegacyContainerVersion;
    legacyRsa.keyType = 1;
    legacyRsa.label = "rsa-legacy-v1";
    legacyRsa.payload.insert(legacyRsa.payload.end(), {'K', 'B', 'L', 'G', '1'});
    legacyRsa.payload.insert(legacyRsa.payload.end(), rsaDer.begin(), rsaDer.end());
    records.push_back(legacyRsa);

    Options opt;
    opt.integrityKey.assign(32, 0x7e);
    Guard guard(opt);
    Manifest m;
    m.kind = BackupKind::Full;
    m.backupId = "openssl-key-scenarios";
    m.keyCount = records.size();
    m.serviceVersion = "test";
    std::string backupPath = root + "/keys.kbi";
    size_t idx = 0;
    RecordSource source = [&](Record& out) -> bool {
        if (idx >= records.size()) return false;
        out = records[idx++];
        return true;
    };
    KBI_CHECK_OK(guard.writeBackup(backupPath, m, source));

    KeyMapSink sink;
    KBI_CHECK_OK(guard.restore(backupPath, sink));
    KBI_CHECK_EQ(sink.keys.size(), 3u);

    EVP_PKEY* restoredRsa = parseKeyDer(sink.keys[1]);
    EVP_PKEY* restoredEc = parseKeyDer(sink.keys[2]);
    KBI_CHECK(restoredRsa != nullptr);
    KBI_CHECK(restoredEc != nullptr);
    if (restoredRsa) KBI_CHECK(signVerifyRoundtrip(restoredRsa, message));
    if (restoredEc) KBI_CHECK(signVerifyRoundtrip(restoredEc, message));

    // Simulate the service's version migration: strip the legacy prefix.
    std::vector<uint8_t> legacyBlob = sink.keys[3];
    KBI_CHECK(legacyBlob.size() >= 5 && memcmp(legacyBlob.data(), "KBLG1", 5) == 0);
    std::vector<uint8_t> migrated(legacyBlob.begin() + 5, legacyBlob.end());
    EVP_PKEY* migratedRsa = parseKeyDer(migrated);
    KBI_CHECK(migratedRsa != nullptr);
    if (migratedRsa) KBI_CHECK(signVerifyRoundtrip(migratedRsa, message));

    if (rsaOriginal) EVP_PKEY_free(rsaOriginal);
    if (ecOriginal) EVP_PKEY_free(ecOriginal);
    if (restoredRsa) EVP_PKEY_free(restoredRsa);
    if (restoredEc) EVP_PKEY_free(restoredEc);
    if (migratedRsa) EVP_PKEY_free(migratedRsa);
    ERR_clear_error();

    std::cout << "[test] OpenSSL key scenarios finished\n";
    return kbi_test::g_failures == 0;
}

#else  // !KBI_WITH_OPENSSL

bool runOpenSslKeyScenarios() {
    std::cout << "[test] OpenSSL key-pair scenarios skipped "
                 "(KBI_WITH_OPENSSL not defined)\n";
    return true;
}

#endif
