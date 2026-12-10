/*
 * BackupCrypto.h - internal primitives for KeyBackupIntegrity.
 *
 * Header-only, dependency-free (POSIX + C++11): streaming SHA-256,
 * HMAC-SHA-256, constant-time comparison, secure zeroing, random bytes,
 * bounded little-endian codecs, a memory budget and small POSIX file /
 * locking / directory helpers.
 */
#ifndef KBI_BACKUP_CRYPTO_H
#define KBI_BACKUP_CRYPTO_H

#include "KeyBackupIntegrity.h"

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace kbi {
namespace detail {

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), streaming
// ---------------------------------------------------------------------------
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_[0] = 0x6a09e667u;
        state_[1] = 0xbb67ae85u;
        state_[2] = 0x3c6ef372u;
        state_[3] = 0xa54ff53au;
        state_[4] = 0x510e527fu;
        state_[5] = 0x9b05688cu;
        state_[6] = 0x1f83d9abu;
        state_[7] = 0x5be0cd19u;
        bitLen_ = 0;
        bufLen_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        if (len == 0 || data == nullptr) return;
        bitLen_ += static_cast<uint64_t>(len) * 8u;
        if (bufLen_ != 0) {
            size_t need = 64u - bufLen_;
            size_t take = std::min(need, len);
            memcpy(buf_ + bufLen_, data, take);
            bufLen_ += take;
            data += take;
            len -= take;
            if (bufLen_ == 64u) {
                compress(buf_);
                bufLen_ = 0;
            }
        }
        while (len >= 64u) {
            compress(data);
            data += 64u;
            len -= 64u;
        }
        if (len != 0) {
            memcpy(buf_ + bufLen_, data, len);
            bufLen_ += len;
        }
    }

    void finish(std::array<uint8_t, 32>& out) {
        uint64_t bits = bitLen_;
        buf_[bufLen_++] = 0x80u;
        if (bufLen_ > 56u) {
            while (bufLen_ < 64u) buf_[bufLen_++] = 0;
            compress(buf_);
            bufLen_ = 0;
        }
        while (bufLen_ < 56u) buf_[bufLen_++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf_[bufLen_++] = static_cast<uint8_t>((bits >> (i * 8)) & 0xffu);
        }
        compress(buf_);
        for (size_t i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
        }
        reset();
    }

    static std::array<uint8_t, 32> oneShot(const uint8_t* data, size_t len) {
        Sha256 h;
        h.update(data, len);
        std::array<uint8_t, 32> out{};
        h.finish(out);
        return out;
    }

private:
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t* block) {
        static const uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + s1 + ch + kK[i] + w[i];
            uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    uint32_t state_[8];
    uint8_t buf_[64];
    size_t bufLen_;
    uint64_t bitLen_;
};

// ---------------------------------------------------------------------------
// HMAC-SHA-256 (RFC 2104), streaming
// ---------------------------------------------------------------------------
inline void secureZero(void* ptr, size_t len);
class HmacSha256 {
public:
    HmacSha256(const uint8_t* key, size_t keyLen) {
        uint8_t keyBlock[64];
        memset(keyBlock, 0, sizeof(keyBlock));
        if (keyLen > 64u) {
            Sha256 kh;
            kh.update(key, keyLen);
            std::array<uint8_t, 32> digest{};
            kh.finish(digest);
            memcpy(keyBlock, digest.data(), 32);
        } else if (keyLen != 0 && key != nullptr) {
            memcpy(keyBlock, key, keyLen);
        }
        uint8_t ipad[64], opad[64];
        for (size_t i = 0; i < 64; ++i) {
            ipad[i] = keyBlock[i] ^ 0x36u;
            opad[i] = keyBlock[i] ^ 0x5cu;
        }
        inner_.update(ipad, sizeof(ipad));
        outer_.update(opad, sizeof(opad));
        secureZero(keyBlock, sizeof(keyBlock));
        secureZero(ipad, sizeof(ipad));
        secureZero(opad, sizeof(opad));
    }

    void update(const uint8_t* data, size_t len) { inner_.update(data, len); }

    void finish(std::array<uint8_t, 32>& out) {
        std::array<uint8_t, 32> innerDigest{};
        inner_.finish(innerDigest);
        outer_.update(innerDigest.data(), innerDigest.size());
        outer_.finish(out);
    }

    static std::array<uint8_t, 32> compute(const std::vector<uint8_t>& key,
                                           const uint8_t* data, size_t len) {
        HmacSha256 mac(key.empty() ? nullptr : key.data(), key.size());
        mac.update(data, len);
        std::array<uint8_t, 32> out{};
        mac.finish(out);
        return out;
    }

private:
    Sha256 inner_;
    Sha256 outer_;
};

inline bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    if (a == nullptr || b == nullptr) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

inline void secureZero(void* ptr, size_t len) {
    if (ptr == nullptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len-- != 0) *p++ = 0;
#if defined(__GNUC__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

inline void randomBytes(uint8_t* out, size_t len) {
    if (out == nullptr || len == 0) return;
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t done = 0;
        while (done < len) {
            ssize_t r = ::read(fd, out + done, len - done);
            if (r > 0) { done += static_cast<size_t>(r); continue; }
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        ::close(fd);
        if (done == len) return;
    }
    // Fallback only (never used for key derivation material).
    uint64_t seed = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(out)) ^
        static_cast<uint64_t>(::getpid()) ^
        static_cast<uint64_t>(::time(nullptr));
    for (size_t i = 0; i < len; ++i) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = static_cast<uint8_t>((seed >> 33) & 0xffu);
    }
}

inline std::string toHex(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0f];
        out[i * 2 + 1] = kHex[data[i] & 0x0f];
    }
    return out;
}

// Returns false if the hex string is malformed or has odd length.
inline bool fromHex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c, uint8_t& v) -> bool {
        if (c >= '0' && c <= '9') { v = static_cast<uint8_t>(c - '0'); return true; }
        if (c >= 'a' && c <= 'f') { v = static_cast<uint8_t>(c - 'a' + 10); return true; }
        if (c >= 'A' && c <= 'F') { v = static_cast<uint8_t>(c - 'A' + 10); return true; }
        return false;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t hi = 0, lo = 0;
        if (!nibble(hex[i], hi) || !nibble(hex[i + 1], lo)) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Little-endian bounded codec
// ---------------------------------------------------------------------------
inline void putU16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xff));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}
inline void putU32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xff));
}
inline void putU64(std::vector<uint8_t>& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xff));
}

inline uint16_t getU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
inline uint32_t getU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t getU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline void storeU16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xff);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
}
inline void storeU32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xff);
}
inline void storeU64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xff);
}

// Bounds-checked sequential reader over a fixed buffer.
class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    bool u8(uint8_t& v) {
        if (pos_ + 1 > size_) return false;
        v = data_[pos_++];
        return true;
    }
    bool u16(uint16_t& v) {
        if (pos_ + 2 > size_) return false;
        v = getU16(data_ + pos_);
        pos_ += 2;
        return true;
    }
    bool u32(uint32_t& v) {
        if (pos_ + 4 > size_) return false;
        v = getU32(data_ + pos_);
        pos_ += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (pos_ + 8 > size_) return false;
        v = getU64(data_ + pos_);
        pos_ += 8;
        return true;
    }
    bool bytes(size_t n, const uint8_t*& out) {
        if (n > size_ - pos_) return false;
        out = data_ + pos_;
        pos_ += n;
        return true;
    }
    bool string(uint16_t maxLen, std::string& out) {
        uint16_t len = 0;
        if (!u16(len) || len > maxLen) return false;
        const uint8_t* p = nullptr;
        if (!bytes(len, p)) return false;
        out.assign(reinterpret_cast<const char*>(p), len);
        return true;
    }
    size_t remaining() const { return size_ - pos_; }
    size_t position() const { return pos_; }
    void seek(size_t pos) { pos_ = pos; }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_ = 0;
};

// ---------------------------------------------------------------------------
// Memory budget: every large component-owned allocation is reserved here so
// that recovery has an enforced hard ceiling (not just a convention).
// ---------------------------------------------------------------------------
class MemoryBudget {
public:
    explicit MemoryBudget(size_t limit) : limit_(limit) {}

    bool reserve(size_t bytes) {
        if (bytes > limit_ || used_ > limit_ - bytes) return false;
        used_ += bytes;
        if (used_ > peak_) peak_ = used_;
        return true;
    }
    void release(size_t bytes) {
        if (bytes <= used_) used_ -= bytes;
        else used_ = 0;
    }
    size_t used() const { return used_; }
    size_t peak() const { return peak_; }
    size_t limit() const { return limit_; }

    // RAII reservation for a buffer that lives for a scope.
    class Reservation {
    public:
        Reservation(MemoryBudget& b, size_t n) : b_(b), n_(n), ok_(b.reserve(n)) {}
        ~Reservation() { if (ok_) b_.release(n_); }
        bool ok() const { return ok_; }
    private:
        MemoryBudget& b_;
        size_t n_;
        bool ok_;
    };

private:
    size_t limit_;
    size_t used_ = 0;
    size_t peak_ = 0;
};

// ---------------------------------------------------------------------------
// POSIX file helpers
// ---------------------------------------------------------------------------
class ScopedFd {
public:
    ScopedFd() : fd_(-1) {}
    explicit ScopedFd(int fd) : fd_(fd) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& other) : fd_(other.fd_) { other.fd_ = -1; }
    ScopedFd& operator=(ScopedFd&& other) {
        if (this != &other) { reset(); fd_ = other.fd_; other.fd_ = -1; }
        return *this;
    }
    int get() const { return fd_; }
    int release() { int f = fd_; fd_ = -1; return f; }
    void reset(int fd = -1) { if (fd_ >= 0) ::close(fd_); fd_ = fd; }
    bool valid() const { return fd_ >= 0; }

private:
    int fd_;
};

inline bool readExact(int fd, void* buf, size_t n, Sha256* hash = nullptr) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::read(fd, p + done, n - done);
        if (r > 0) {
            if (hash != nullptr) hash->update(p + done, static_cast<size_t>(r));
            done += static_cast<size_t>(r);
        } else if (r == 0) {
            return false; // EOF before n bytes
        } else if (errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

inline bool writeAll(int fd, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::write(fd, p + done, n - done);
        if (r > 0) { done += static_cast<size_t>(r); }
        else if (r < 0 && errno == EINTR) { continue; }
        else { return false; }
    }
    return true;
}

inline bool writeAllAt(int fd, off_t offset, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::pwrite(fd, p + done, n - done, offset + static_cast<off_t>(done));
        if (r > 0) { done += static_cast<size_t>(r); }
        else if (r < 0 && errno == EINTR) { continue; }
        else { return false; }
    }
    return true;
}

inline bool fileSize(const std::string& path, uint64_t& sizeOut) {
    struct stat st;
    if (::stat(path.c_str(), &st) != 0) return false;
    sizeOut = static_cast<uint64_t>(st.st_size);
    return true;
}

inline bool fdFileSize(int fd, uint64_t& sizeOut) {
    struct stat st;
    if (::fstat(fd, &st) != 0) return false;
    sizeOut = static_cast<uint64_t>(st.st_size);
    return true;
}

inline bool ensureDirectory(const std::string& path, mode_t mode = 0700) {
    if (path.empty()) return false;
    struct stat st;
    if (::stat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    std::string parent = path;
    size_t slash = parent.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        if (!ensureDirectory(parent.substr(0, slash), mode)) return false;
    }
    if (::mkdir(path.c_str(), mode) == 0) return true;
    return errno == EEXIST;
}

inline bool removeAll(const std::string& path) {
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) return errno == ENOENT;
    if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
        DIR* dir = ::opendir(path.c_str());
        if (dir == nullptr) return false;
        struct dirent* entry;
        while ((entry = ::readdir(dir)) != nullptr) {
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            if (!removeAll(path + "/" + name)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
        return ::rmdir(path.c_str()) == 0 || errno == ENOENT;
    }
    return ::unlink(path.c_str()) == 0 || errno == ENOENT;
}

inline std::string readLinkTarget(const std::string& linkPath) {
    char buf[PATH_MAX];
    ssize_t n = ::readlink(linkPath.c_str(), buf, sizeof(buf) - 1);
    if (n < 0) return std::string();
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
}

// Atomically replace symlink at linkPath with a symlink to target.  The
// temporary symlink lives in the same directory so rename(2) is atomic.
inline bool atomicSymlinkSwap(const std::string& linkPath,
                             const std::string& targetRelative,
                             const std::string& tmpLinkPath) {
    if (::symlink(targetRelative.c_str(), tmpLinkPath.c_str()) != 0) return false;
    if (::rename(tmpLinkPath.c_str(), linkPath.c_str()) != 0) {
        ::unlink(tmpLinkPath.c_str());
        return false;
    }
    int dirFd = ::open(linkPath.substr(0, linkPath.find_last_of('/') + 1).c_str(),
                       O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd >= 0) { ::fsync(dirFd); ::close(dirFd); }
    return true;
}

// Cross-process exclusive lock on lockPath (created if missing).  Used
// together with the in-process registry mutex to serialize all restorers
// that share a state root, including nodes sharing a POSIX filesystem.
class ScopedFileLock {
public:
    ScopedFileLock() : fd_(-1), locked_(false) {}

    Result acquire(const std::string& lockPath, bool blocking) {
        if (lockPath.empty()) return Result::success();
        fd_ = ::open(lockPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd_ < 0) {
            return Result::failure(Status::IoError,
                                   std::string("cannot open lock file: ") + strerror(errno));
        }
        int flags = LOCK_EX;
        if (!blocking) flags |= LOCK_NB;
        if (::flock(fd_, flags) != 0) {
            int err = errno;
            ::close(fd_);
            fd_ = -1;
            if (err == EWOULDBLOCK || err == EAGAIN) {
                return Result::failure(Status::LockBusy,
                                       "another restore holds the target lock");
            }
            return Result::failure(Status::IoError,
                                   std::string("flock failed: ") + strerror(err));
        }
        locked_ = true;
        return Result::success();
    }

    ~ScopedFileLock() { release(); }
    void release() {
        if (locked_ && fd_ >= 0) { ::flock(fd_, LOCK_UN); locked_ = false; }
        if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
    }

private:
    int fd_;
    bool locked_;
};

// Process-wide registry of per-target mutexes so that threads in one process
// are serialized exactly like processes via flock.  Keyed by lock path.
class MutexRegistry {
public:
    static std::mutex& forKey(const std::string& key) {
        static MutexRegistry instance;
        std::lock_guard<std::mutex> guard(instance.registryMutex_);
        std::unique_ptr<std::mutex>& m = instance.map_[key];
        if (!m) m.reset(new std::mutex());
        return *m;
    }

private:
    MutexRegistry() = default;
    std::mutex registryMutex_;
    std::map<std::string, std::unique_ptr<std::mutex>> map_;
};

inline uint64_t fnv1a64(const std::string& s) {
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

inline std::string makeRandomSuffix() {
    uint8_t raw[8];
    randomBytes(raw, sizeof(raw));
    return toHex(raw, sizeof(raw));
}

inline uint64_t currentTimeSeconds() {
    return static_cast<uint64_t>(::time(nullptr));
}

} // namespace detail
} // namespace kbi

#endif // KBI_BACKUP_CRYPTO_H
