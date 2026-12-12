/*
 * Copyright (c) 2026
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "KeyRotation.h"
#include "Sha256.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

namespace softhsm {
namespace keyrotation {

namespace {

const char MAGIC[8] = { 'K', 'R', 'O', 'T', 'A', 'T', 'E', '1' };
const std::uint32_t FORMAT_VERSION = 1;
const std::size_t HASH_SIZE = 32;
const std::string GENERATIONS_DIR = "generations";
const std::string CURRENT_LINK = "CURRENT";
const std::string LOCK_FILE = ".rotation.lock";
const std::string MANIFEST_FILE = "manifest.bin";
const std::string KEYS_DIR = "keys";

typedef std::chrono::steady_clock Clock;

std::string joinPath(const std::string& left, const std::string& right)
{
	if (left.empty()) return right;
	if (left[left.size() - 1] == '/') return left + right;
	return left + "/" + right;
}

unsigned long long nowNs()
{
	return static_cast<unsigned long long>(
		std::chrono::duration_cast<std::chrono::nanoseconds>(
			std::chrono::system_clock::now().time_since_epoch()).count());
}

unsigned long long elapsedMicros(const Clock::time_point& start)
{
	return static_cast<unsigned long long>(
		std::chrono::duration_cast<std::chrono::microseconds>(
			Clock::now() - start).count());
}

bool elapsedExceeded(const Clock::time_point& start,
                     const std::chrono::milliseconds& budget)
{
	return budget.count() > 0 && Clock::now() - start >= budget;
}

bool isDirectory(const std::string& path)
{
	struct stat st;
	return lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool isRegularFile(const std::string& path)
{
	struct stat st;
	return lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool isSymlink(const std::string& path)
{
	struct stat st;
	return lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode);
}

bool pathExists(const std::string& path)
{
	struct stat st;
	return lstat(path.c_str(), &st) == 0;
}

std::string parentPath(const std::string& path)
{
	const std::string::size_type pos = path.find_last_of('/');
	if (pos == std::string::npos) return ".";
	if (pos == 0) return "/";
	return path.substr(0, pos);
}

bool ensureDirectory(const std::string& path, std::string& error)
{
	if (path.empty())
	{
		error = "empty directory path";
		return false;
	}

	if (isDirectory(path)) return true;

	if (path != "/")
	{
		const std::string parent = parentPath(path);
		if (parent != path && !ensureDirectory(parent, error))
		{
			return false;
		}
	}

	if (mkdir(path.c_str(), 0700) == 0) return true;
	if (errno == EEXIST && isDirectory(path)) return true;

	error = std::string("mkdir ") + path + ": " + std::strerror(errno);
	return false;
}

bool removeTree(const std::string& path)
{
	struct stat st;
	if (lstat(path.c_str(), &st) != 0) return errno == ENOENT;

	if (!S_ISDIR(st.st_mode))
	{
		return unlink(path.c_str()) == 0 || errno == ENOENT;
	}

	DIR* directory = opendir(path.c_str());
	if (directory == NULL) return false;

	bool ok = true;
	struct dirent* entry = NULL;
	while ((entry = readdir(directory)) != NULL)
	{
		if (std::strcmp(entry->d_name, ".") == 0 ||
		    std::strcmp(entry->d_name, "..") == 0)
		{
			continue;
		}

		if (!removeTree(joinPath(path, entry->d_name))) ok = false;
	}

	closedir(directory);

	if (rmdir(path.c_str()) != 0 && errno != ENOENT) ok = false;
	return ok;
}

bool fsyncFileDescriptor(int fd)
{
	while (fsync(fd) != 0)
	{
		if (errno == EINTR) continue;
		return false;
	}
	return true;
}

bool fsyncPath(const std::string& path, std::string& error)
{
	const int flags = O_RDONLY
#ifdef O_CLOEXEC
		| O_CLOEXEC
#endif
#ifdef O_DIRECTORY
		| O_DIRECTORY
#endif
		;

	const int fd = open(path.c_str(), flags);
	if (fd < 0)
	{
		error = std::string("open for fsync ") + path + ": " +
		        std::strerror(errno);
		return false;
	}

	const bool ok = fsyncFileDescriptor(fd);
	const int savedErrno = errno;
	close(fd);

	if (!ok)
	{
		error = std::string("fsync ") + path + ": " +
		        std::strerror(savedErrno);
		return false;
	}
	return true;
}

bool writeAll(int fd, const unsigned char* data, std::size_t size)
{
	while (size > 0)
	{
		const ssize_t written = write(fd, data, size);
		if (written < 0)
		{
			if (errno == EINTR) continue;
			return false;
		}
		if (written == 0) return false;
		data += written;
		size -= static_cast<std::size_t>(written);
	}
	return true;
}

bool writeFileExclusive(const std::string& path,
                        const unsigned char* data,
                        std::size_t size,
                        bool durable,
                        std::string& error)
{
	const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL
#ifdef O_CLOEXEC
	                    | O_CLOEXEC
#endif
	                    , 0600);
	if (fd < 0)
	{
		error = std::string("open for write ") + path + ": " +
		        std::strerror(errno);
		return false;
	}

	bool ok = writeAll(fd, data, size);
	if (!ok)
	{
		error = std::string("write ") + path + ": " +
		        std::strerror(errno);
	}

	if (ok && durable && !fsyncFileDescriptor(fd))
	{
		error = std::string("fsync ") + path + ": " +
		        std::strerror(errno);
		ok = false;
	}

	if (close(fd) != 0 && ok)
	{
		error = std::string("close ") + path + ": " +
		        std::strerror(errno);
		ok = false;
	}
	return ok;
}

bool readFileLimited(const std::string& path,
                     std::size_t maximum,
                     std::vector<unsigned char>& data,
                     std::string& error)
{
	const int fd = open(path.c_str(), O_RDONLY
#ifdef O_CLOEXEC
	                    | O_CLOEXEC
#endif
	                    );
	if (fd < 0)
	{
		error = std::string("open for read ") + path + ": " +
		        std::strerror(errno);
		return false;
	}

	struct stat st;
	if (fstat(fd, &st) != 0)
	{
		error = std::string("stat ") + path + ": " + std::strerror(errno);
		close(fd);
		return false;
	}

	if (!S_ISREG(st.st_mode))
	{
		error = path + " is not a regular file";
		close(fd);
		return false;
	}

	if (st.st_size < 0 || static_cast<unsigned long long>(st.st_size) > maximum)
	{
		std::ostringstream stream;
		stream << path << " exceeds the size limit (" << st.st_size
		       << " > " << maximum << ")";
		error = stream.str();
		close(fd);
		return false;
	}

	data.resize(static_cast<std::size_t>(st.st_size));
	std::size_t offset = 0;
	while (offset < data.size())
	{
		const ssize_t got = read(fd, &data[offset], data.size() - offset);
		if (got < 0)
		{
			if (errno == EINTR) continue;
			error = std::string("read ") + path + ": " +
			        std::strerror(errno);
			close(fd);
			return false;
		}
		if (got == 0)
		{
			error = path + " was truncated while reading";
			close(fd);
			return false;
		}
		offset += static_cast<std::size_t>(got);
	}

	unsigned char extra = 0;
	ssize_t got = 0;
	do
	{
		got = read(fd, &extra, 1);
	} while (got < 0 && errno == EINTR);
	if (got > 0)
	{
		error = path + " has trailing data";
		close(fd);
		return false;
	}
	if (got < 0)
	{
		error = std::string("read ") + path + ": " + std::strerror(errno);
		close(fd);
		return false;
	}

	close(fd);
	return true;
}

bool readSymlink(const std::string& path, std::string& target, std::string& error)
{
	char buffer[4096];
	const ssize_t size = readlink(path.c_str(), buffer, sizeof(buffer) - 1);
	if (size < 0)
	{
		error = std::string("readlink ") + path + ": " +
		        std::strerror(errno);
		return false;
	}

	buffer[size] = '\0';
	target.assign(buffer, static_cast<std::size_t>(size));
	return true;
}

bool replaceSymlink(const std::string& target,
                    const std::string& linkPath,
                    std::string& error,
                    bool& replaced)
{
	replaced = false;
	const std::string temporary = linkPath + ".tmp." + std::to_string(getpid());

	(void) unlink(temporary.c_str());
	if (symlink(target.c_str(), temporary.c_str()) != 0)
	{
		error = std::string("symlink ") + temporary + ": " +
		        std::strerror(errno);
		return false;
	}

	if (rename(temporary.c_str(), linkPath.c_str()) != 0)
	{
		error = std::string("rename ") + temporary + " -> " + linkPath +
		        ": " + std::strerror(errno);
		(void) unlink(temporary.c_str());
		return false;
	}

	replaced = true;
	return true;
}

std::string generationId()
{
	static std::atomic<unsigned long long> sequence(0);
	unsigned char randomBytes[16];
	bool haveRandom = false;

	const int fd = open("/dev/urandom", O_RDONLY
#ifdef O_CLOEXEC
	                    | O_CLOEXEC
#endif
	                    );
	if (fd >= 0)
	{
		std::size_t offset = 0;
		while (offset < sizeof(randomBytes))
		{
			const ssize_t got = read(fd, randomBytes + offset,
			                         sizeof(randomBytes) - offset);
			if (got <= 0) break;
			offset += static_cast<std::size_t>(got);
		}
		haveRandom = offset == sizeof(randomBytes);
		close(fd);
	}

	if (!haveRandom)
	{
		const unsigned long long value =
			nowNs() ^ (static_cast<unsigned long long>(getpid()) << 32) ^
			sequence.load();
		for (std::size_t i = 0; i < sizeof(randomBytes); ++i)
		{
			randomBytes[i] = static_cast<unsigned char>(value >> ((i % 8) * 8));
		}
	}

	static const char hex[] = "0123456789abcdef";
	std::string result("g-");
	for (std::size_t i = 0; i < sizeof(randomBytes); ++i)
	{
		result.push_back(hex[randomBytes[i] >> 4]);
		result.push_back(hex[randomBytes[i] & 0x0f]);
	}
	result.push_back('-');
	result.append(std::to_string(sequence.fetch_add(1)));
	return result;
}

bool validGenerationName(const std::string& name)
{
	if (name.empty() || name[0] == '.') return false;
	for (std::size_t i = 0; i < name.size(); ++i)
	{
		const char c = name[i];
		if (!((c >= 'a' && c <= 'z') ||
		      (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') ||
		      c == '-' || c == '_'))
		{
			return false;
		}
	}
	return true;
}

void appendU32(std::vector<unsigned char>& output, std::uint32_t value)
{
	for (unsigned int i = 0; i < 4; ++i)
	{
		output.push_back(static_cast<unsigned char>(value >> (i * 8)));
	}
}

void appendU64(std::vector<unsigned char>& output, std::uint64_t value)
{
	for (unsigned int i = 0; i < 8; ++i)
	{
		output.push_back(static_cast<unsigned char>(value >> (i * 8)));
	}
}

void appendString(std::vector<unsigned char>& output, const std::string& value)
{
	appendU32(output, static_cast<std::uint32_t>(value.size()));
	output.insert(output.end(), value.begin(), value.end());
}

bool available(const std::vector<unsigned char>& input,
               std::size_t offset,
               std::size_t size)
{
	return offset <= input.size() && size <= input.size() - offset;
}

bool readU32(const std::vector<unsigned char>& input,
             std::size_t& offset,
             std::uint32_t& value)
{
	if (!available(input, offset, 4)) return false;
	value = static_cast<std::uint32_t>(input[offset]) |
	        (static_cast<std::uint32_t>(input[offset + 1]) << 8) |
	        (static_cast<std::uint32_t>(input[offset + 2]) << 16) |
	        (static_cast<std::uint32_t>(input[offset + 3]) << 24);
	offset += 4;
	return true;
}

bool readU64(const std::vector<unsigned char>& input,
             std::size_t& offset,
             unsigned long long& value)
{
	if (!available(input, offset, 8)) return false;
	value = 0;
	for (unsigned int i = 0; i < 8; ++i)
	{
		value |= static_cast<unsigned long long>(input[offset + i]) << (i * 8);
	}
	offset += 8;
	return true;
}

bool readString(const std::vector<unsigned char>& input,
                std::size_t& offset,
                std::string& value,
                std::size_t maximum)
{
	std::uint32_t size = 0;
	if (!readU32(input, offset, size)) return false;
	if (size > maximum || !available(input, offset, size)) return false;
	value.assign(reinterpret_cast<const char*>(&input[offset]), size);
	offset += size;
	return true;
}

struct ManifestEntry
{
	std::string id;
	std::string keyType;
	std::string label;
	unsigned long long version;
	unsigned long long payloadSize;
	std::array<unsigned char, HASH_SIZE> payloadHash;

	ManifestEntry() : version(0), payloadSize(0)
	{
		payloadHash.fill(0);
	}
};

struct Manifest
{
	std::string generation;
	std::string parentGeneration;
	unsigned long long revision;
	unsigned long long createdAtNs;
	unsigned long long payloadBytes;
	std::vector<ManifestEntry> entries;

	Manifest() : revision(0), createdAtNs(0), payloadBytes(0) {}
};

std::vector<unsigned char> encodeManifest(const Manifest& manifest)
{
	std::vector<unsigned char> output;
	output.insert(output.end(), MAGIC, MAGIC + sizeof(MAGIC));
	appendU32(output, FORMAT_VERSION);
	appendU32(output, 0);
	appendU64(output, manifest.revision);
	appendU64(output, manifest.createdAtNs);
	appendString(output, manifest.generation);
	appendString(output, manifest.parentGeneration);
	appendU32(output, static_cast<std::uint32_t>(manifest.entries.size()));
	appendU64(output, manifest.payloadBytes);

	for (std::size_t i = 0; i < manifest.entries.size(); ++i)
	{
		const ManifestEntry& entry = manifest.entries[i];
		appendString(output, entry.id);
		appendString(output, entry.keyType);
		appendString(output, entry.label);
		appendU64(output, entry.version);
		appendU64(output, entry.payloadSize);
		output.insert(output.end(), entry.payloadHash.begin(),
		              entry.payloadHash.end());
	}

	const std::array<unsigned char, HASH_SIZE> digest =
		detail::Sha256::hash(output.empty() ? NULL : &output[0], output.size());
	output.insert(output.end(), digest.begin(), digest.end());
	return output;
}

bool decodeManifest(const std::vector<unsigned char>& input,
                    std::size_t maxKeys,
                    Manifest& manifest,
                    std::string& error)
{
	if (input.size() < sizeof(MAGIC) + HASH_SIZE)
	{
		error = "manifest is truncated";
		return false;
	}

	const std::size_t contentSize = input.size() - HASH_SIZE;
	const std::array<unsigned char, HASH_SIZE> actual =
		detail::Sha256::hash(&input[0], contentSize);
	if (!detail::constantTimeEqual(actual.data(), &input[contentSize],
	                               HASH_SIZE))
	{
		error = "manifest checksum mismatch";
		return false;
	}

	if (std::memcmp(&input[0], MAGIC, sizeof(MAGIC)) != 0)
	{
		error = "invalid manifest magic";
		return false;
	}

	std::size_t offset = sizeof(MAGIC);
	std::uint32_t version = 0;
	std::uint32_t flags = 0;
	std::uint32_t keyCount = 0;
	if (!readU32(input, offset, version) || version != FORMAT_VERSION)
	{
		error = "unsupported manifest version";
		return false;
	}
	if (!readU32(input, offset, flags) || flags != 0)
	{
		error = "unsupported manifest flags";
		return false;
	}
	if (!readU64(input, offset, manifest.revision) ||
	    !readU64(input, offset, manifest.createdAtNs) ||
	    !readString(input, offset, manifest.generation, 4096) ||
	    !readString(input, offset, manifest.parentGeneration, 4096) ||
	    !readU32(input, offset, keyCount) ||
	    !readU64(input, offset, manifest.payloadBytes))
	{
		error = "manifest header is truncated";
		return false;
	}

	if (!validGenerationName(manifest.generation))
	{
		error = "invalid generation name in manifest";
		return false;
	}

	if (manifest.parentGeneration.size() != 0 &&
	    !validGenerationName(manifest.parentGeneration))
	{
		error = "invalid parent generation in manifest";
		return false;
	}

	if (keyCount > maxKeys)
	{
		error = "manifest key count exceeds the configured limit";
		return false;
	}

	std::set<std::string> ids;
	unsigned long long totalBytes = 0;
	manifest.entries.clear();
	manifest.entries.reserve(keyCount);

	for (std::uint32_t i = 0; i < keyCount; ++i)
	{
		ManifestEntry entry;
		if (!readString(input, offset, entry.id, 1024 * 1024) ||
		    !readString(input, offset, entry.keyType, 1024 * 1024) ||
		    !readString(input, offset, entry.label, 1024 * 1024) ||
		    !readU64(input, offset, entry.version) ||
		    !readU64(input, offset, entry.payloadSize) ||
		    !available(input, offset, HASH_SIZE))
		{
			error = "manifest entry is truncated";
			return false;
		}

		if (entry.id.empty() || !ids.insert(entry.id).second)
		{
			error = "manifest contains an empty or duplicate key id";
			return false;
		}

		if (entry.payloadSize >
		    static_cast<unsigned long long>(static_cast<std::size_t>(-1)) ||
		    totalBytes > static_cast<unsigned long long>(
			    static_cast<std::size_t>(-1)) - entry.payloadSize)
		{
			error = "manifest payload size overflows";
			return false;
		}

		std::copy(&input[offset], &input[offset] + HASH_SIZE,
		          entry.payloadHash.begin());
		offset += HASH_SIZE;
		totalBytes += entry.payloadSize;
		manifest.entries.push_back(entry);
	}

	if (offset != contentSize)
	{
		error = "manifest has trailing data";
		return false;
	}

	if (totalBytes != manifest.payloadBytes)
	{
		error = "manifest payload size mismatch";
		return false;
	}

	return true;
}

std::string keyFileName(std::size_t index)
{
	char name[32];
	std::snprintf(name, sizeof(name), "%08zu.key", index);
	return std::string(name);
}

bool validateKeys(const std::vector<KeyRecord>& keys,
                  const Options& options,
                  std::string& error)
{
	if (keys.size() > options.maxKeyCount)
	{
		error = "key count exceeds the configured limit";
		return false;
	}

	std::set<std::string> ids;
	std::size_t total = 0;
	for (std::size_t i = 0; i < keys.size(); ++i)
	{
		const KeyRecord& key = keys[i];
		if (key.id.empty())
		{
			error = "key id must not be empty";
			return false;
		}
		if (key.id.size() > 1024 * 1024 ||
		    key.keyType.size() > 1024 * 1024 ||
		    key.label.size() > 1024 * 1024)
		{
			error = "key metadata exceeds the configured limit";
			return false;
		}
		if (!ids.insert(key.id).second)
		{
			error = "duplicate key id: " + key.id;
			return false;
		}
		if (key.payload.size() > options.maxKeyBytes)
		{
			error = "key payload exceeds maxKeyBytes";
			return false;
		}
		if (key.payload.size() > options.maxTotalBytes)
		{
			error = "total key payload exceeds maxTotalBytes";
			return false;
		}
		if (total > options.maxTotalBytes - key.payload.size())
		{
			error = "total key payload exceeds maxTotalBytes";
			return false;
		}
		total += key.payload.size();
	}
	return true;
}

class RotationLock
{
public:
	RotationLock() : fd(-1) {}

	~RotationLock()
	{
		if (fd >= 0)
		{
			(void) flock(fd, LOCK_UN);
			close(fd);
			fd = -1;
		}
		if (memoryLock)
		{
			memoryLock->unlock();
		}
	}

	bool acquire(const std::string& root,
	             const Clock::time_point& deadline,
	             std::string& error)
	{
		memoryLock = processMutex(root);
		const bool acquired =
			deadline <= Clock::now() ? memoryLock->try_lock() :
			memoryLock->try_lock_until(deadline);
		if (!acquired)
		{
			error = "timed out waiting for the in-process rotation lock";
			memoryLock.reset();
			return false;
		}

		const std::string lockPath = joinPath(root, LOCK_FILE);
		fd = open(lockPath.c_str(), O_RDWR | O_CREAT
#ifdef O_CLOEXEC
		          | O_CLOEXEC
#endif
		          , 0600);
		if (fd < 0)
		{
			error = std::string("open lock file ") + lockPath + ": " +
			        std::strerror(errno);
			return false;
		}

		for (;;)
		{
			if (flock(fd, LOCK_EX | LOCK_NB) == 0) return true;
			if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR)
			{
				error = std::string("flock ") + lockPath + ": " +
				        std::strerror(errno);
				return false;
			}
			if (Clock::now() >= deadline)
			{
				error = "timed out waiting for another replica to rotate";
				return false;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	}

private:
	static std::shared_ptr<std::timed_mutex> processMutex(
		const std::string& root)
	{
		static std::mutex registryMutex;
		static std::map<std::string, std::weak_ptr<std::timed_mutex> > registry;

		std::lock_guard<std::mutex> guard(registryMutex);
		std::weak_ptr<std::timed_mutex>& weak = registry[root];
		std::shared_ptr<std::timed_mutex> mutex = weak.lock();
		if (!mutex)
		{
			mutex.reset(new std::timed_mutex());
			weak = mutex;
		}
		return mutex;
	}

	int fd;
	std::shared_ptr<std::timed_mutex> memoryLock;
};

Clock::time_point lockDeadline(const Clock::time_point& start,
                               const Options& options)
{
	Clock::time_point deadline = start + options.lockTimeout;
	if (options.maxRotationLatency.count() > 0)
	{
		const Clock::time_point latencyDeadline =
			start + options.maxRotationLatency;
		if (latencyDeadline < deadline) deadline = latencyDeadline;
	}
	return deadline;
}

void cleanupStaging(const std::string& root)
{
	const std::string path = joinPath(root, GENERATIONS_DIR);
	DIR* directory = opendir(path.c_str());
	if (directory == NULL) return;

	struct dirent* entry = NULL;
	while ((entry = readdir(directory)) != NULL)
	{
		const std::string name = entry->d_name;
		if (name.compare(0, 9, ".staging-") == 0)
		{
			(void) removeTree(joinPath(path, name));
		}
	}
	closedir(directory);
}

Result errorResult(Status status,
                   const std::string& detail,
                   unsigned long long latencyMicros)
{
	Result result;
	result.status = status;
	result.detail = detail;
	result.latencyMicros = latencyMicros;
	return result;
}

} // namespace

const char* statusName(Status status)
{
	switch (status)
	{
	case Status::Ok: return "Ok";
	case Status::InvalidArgument: return "InvalidArgument";
	case Status::NotFound: return "NotFound";
	case Status::LockTimeout: return "LockTimeout";
	case Status::Conflict: return "Conflict";
	case Status::CorruptState: return "CorruptState";
	case Status::IntegrityFailure: return "IntegrityFailure";
	case Status::LatencyExceeded: return "LatencyExceeded";
	case Status::ValidationRejected: return "ValidationRejected";
	case Status::IoError: return "IoError";
	case Status::InternalError: return "InternalError";
	}
	return "Unknown";
}

const char* statusDescription(Status status)
{
	switch (status)
	{
	case Status::Ok:
		return "operation completed";
	case Status::InvalidArgument:
		return "invalid key set or option";
	case Status::NotFound:
		return "no active generation exists";
	case Status::LockTimeout:
		return "another rotation holds the lock";
	case Status::Conflict:
		return "the expected generation is no longer current";
	case Status::CorruptState:
		return "the active generation is malformed";
	case Status::IntegrityFailure:
		return "a key file does not match its manifest";
	case Status::LatencyExceeded:
		return "the rotation budget expired before publication";
	case Status::ValidationRejected:
		return "the service-side key probe rejected the candidate";
	case Status::IoError:
		return "the shared state root could not be accessed";
	case Status::InternalError:
		return "unexpected internal error";
	}
	return "unknown status";
}

class Manager::Impl
{
public:
	explicit Impl(const Options& inOptions) : options(inOptions)
	{
		if (!options.stateRoot.empty() && pathExists(options.stateRoot))
		{
			char resolved[PATH_MAX];
			if (realpath(options.stateRoot.c_str(), resolved) != NULL)
			{
				root = resolved;
			}
		}
	}

	bool prepare(std::string& error)
	{
		if (options.stateRoot.empty())
		{
			error = "stateRoot is empty";
			return false;
		}

		if (root.empty())
		{
			if (!ensureDirectory(options.stateRoot, error)) return false;
			char resolved[PATH_MAX];
			if (realpath(options.stateRoot.c_str(), resolved) == NULL)
			{
				error = std::string("realpath ") + options.stateRoot + ": " +
				        std::strerror(errno);
				return false;
			}
			root = resolved;
		}

		if (!ensureDirectory(root, error)) return false;
		if (!ensureDirectory(joinPath(root, GENERATIONS_DIR), error))
		{
			return false;
		}
		return true;
	}

	Result currentResult(const Clock::time_point& start,
	                     std::string& generation,
	                     std::string* detail = NULL)
	{
		const std::string linkPath = joinPath(root, CURRENT_LINK);
		if (!isSymlink(linkPath))
		{
			if (!pathExists(linkPath))
			{
				return errorResult(Status::NotFound,
				                   "no active generation exists",
				                   elapsedMicros(start));
			}
			return errorResult(Status::CorruptState,
			                   "CURRENT is not a symbolic link",
			                   elapsedMicros(start));
		}

		std::string target;
		std::string error;
		if (!readSymlink(linkPath, target, error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		const std::string prefix = GENERATIONS_DIR + "/";
		if (target.compare(0, prefix.size(), prefix) != 0)
		{
			return errorResult(Status::CorruptState,
			                   "CURRENT points outside the generations directory",
			                   elapsedMicros(start));
		}

		generation = target.substr(prefix.size());
		if (!validGenerationName(generation))
		{
			return errorResult(Status::CorruptState,
			                   "CURRENT contains an invalid generation name",
			                   elapsedMicros(start));
		}

		if (detail != NULL) *detail = target;
		return Result();
	}

	Result readManifest(const std::string& generation,
	                    Manifest& manifest,
	                    const Clock::time_point& start)
	{
		const std::string path =
			joinPath(joinPath(joinPath(root, GENERATIONS_DIR), generation),
			         MANIFEST_FILE);
		if (!isRegularFile(path))
		{
			return errorResult(Status::NotFound,
			                   "generation manifest is missing",
			                   elapsedMicros(start));
		}

		std::vector<unsigned char> data;
		std::string error;
		if (!readFileLimited(path, options.maxManifestBytes, data, error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		if (!decodeManifest(data, options.maxKeyCount, manifest, error))
		{
			return errorResult(Status::CorruptState, error,
			                   elapsedMicros(start));
		}

		if (manifest.generation != generation)
		{
			return errorResult(Status::CorruptState,
			                   "manifest generation does not match CURRENT",
			                   elapsedMicros(start));
		}

		if (manifest.payloadBytes > options.maxTotalBytes)
		{
			return errorResult(Status::CorruptState,
			                   "manifest payload exceeds maxTotalBytes",
			                   elapsedMicros(start));
		}

		return Result();
	}

	Result loadSnapshot(const std::string& generation,
	                    ReadResult& output,
	                    const Clock::time_point& start)
	{
		Manifest manifest;
		Result result = readManifest(generation, manifest, start);
		if (!result.ok()) return result;

		const std::string generationPath =
			joinPath(joinPath(root, GENERATIONS_DIR), generation);
		const std::string keysPath = joinPath(generationPath, KEYS_DIR);
		if (!isDirectory(keysPath))
		{
			return errorResult(Status::CorruptState,
			                   "generation keys directory is missing",
			                   elapsedMicros(start));
		}

		std::vector<KeyRecord> keys;
		keys.reserve(manifest.entries.size());
		std::size_t total = 0;

		for (std::size_t i = 0; i < manifest.entries.size(); ++i)
		{
			const ManifestEntry& entry = manifest.entries[i];
			if (entry.payloadSize > options.maxKeyBytes)
			{
				return errorResult(Status::CorruptState,
				                   "key payload exceeds maxKeyBytes",
				                   elapsedMicros(start));
			}
			if (entry.payloadSize > options.maxTotalBytes ||
			    total > options.maxTotalBytes -
			            static_cast<std::size_t>(entry.payloadSize))
			{
				return errorResult(Status::CorruptState,
				                   "key payload total exceeds maxTotalBytes",
				                   elapsedMicros(start));
			}
			total += static_cast<std::size_t>(entry.payloadSize);

			std::vector<unsigned char> payload;
			std::string error;
			const std::string path = joinPath(keysPath, keyFileName(i));
			if (!readFileLimited(path,
			                     static_cast<std::size_t>(entry.payloadSize),
			                     payload, error))
			{
				return errorResult(Status::IntegrityFailure, error,
				                   elapsedMicros(start));
			}
			if (payload.size() != entry.payloadSize)
			{
				return errorResult(Status::IntegrityFailure,
				                   "key payload length mismatch",
				                   elapsedMicros(start));
			}

			const std::array<unsigned char, HASH_SIZE> actual =
				detail::Sha256::hash(payload.empty() ? NULL : &payload[0],
				                     payload.size());
			if (!detail::constantTimeEqual(actual.data(),
			                               entry.payloadHash.data(),
			                               HASH_SIZE))
			{
				return errorResult(Status::IntegrityFailure,
				                   "key payload checksum mismatch for " +
				                   entry.id,
				                   elapsedMicros(start));
			}

			KeyRecord key;
			key.id = entry.id;
			key.keyType = entry.keyType;
			key.label = entry.label;
			key.version = entry.version;
			key.payload.swap(payload);
			keys.push_back(key);
		}

		output.keys.swap(keys);
		output.snapshot.generation = manifest.generation;
		output.snapshot.parentGeneration = manifest.parentGeneration;
		output.snapshot.revision = manifest.revision;
		output.snapshot.keyCount = manifest.entries.size();
		output.snapshot.payloadBytes = manifest.payloadBytes;
		output.snapshot.createdAtNs = manifest.createdAtNs;
		output.status = Status::Ok;
		output.latencyMicros = elapsedMicros(start);
		return output;
	}

	Result writeGeneration(const std::vector<KeyRecord>& keys,
	                       const std::string& generation,
	                       const std::string& parent,
	                       unsigned long long revision,
	                       const Clock::time_point& start,
	                       std::string& stagingPath,
	                       Manifest& manifest)
	{
		stagingPath = joinPath(joinPath(root, GENERATIONS_DIR),
		                       ".staging-" + generation);
		std::string error;
		if (!ensureDirectory(stagingPath, error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		const std::string keysPath = joinPath(stagingPath, KEYS_DIR);
		if (!ensureDirectory(keysPath, error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		manifest.generation = generation;
		manifest.parentGeneration = parent;
		manifest.revision = revision;
		manifest.createdAtNs = nowNs();
		manifest.payloadBytes = 0;
		manifest.entries.clear();
		manifest.entries.reserve(keys.size());

		for (std::size_t i = 0; i < keys.size(); ++i)
		{
			const KeyRecord& key = keys[i];
			ManifestEntry entry;
			entry.id = key.id;
			entry.keyType = key.keyType;
			entry.label = key.label;
			entry.version = key.version;
			entry.payloadSize = key.payload.size();
			entry.payloadHash = detail::Sha256::hash(
				key.payload.empty() ? NULL : &key.payload[0],
				key.payload.size());

			const std::string keyPath = joinPath(keysPath, keyFileName(i));
			if (!writeFileExclusive(keyPath,
			                        key.payload.empty() ? NULL :
			                        &key.payload[0],
			                        key.payload.size(),
			                        options.durable,
			                        error))
			{
				return errorResult(Status::IoError, error,
				                   elapsedMicros(start));
			}

			manifest.payloadBytes += entry.payloadSize;
			manifest.entries.push_back(entry);

			if (elapsedExceeded(start, options.maxRotationLatency))
			{
				return errorResult(Status::LatencyExceeded,
				                   "rotation budget expired while staging keys",
				                   elapsedMicros(start));
			}
		}

		const std::vector<unsigned char> encoded = encodeManifest(manifest);
		if (encoded.size() > options.maxManifestBytes)
		{
			return errorResult(Status::InvalidArgument,
			                   "encoded manifest exceeds maxManifestBytes",
			                   elapsedMicros(start));
		}

		const std::string manifestPath = joinPath(stagingPath, MANIFEST_FILE);
		if (!writeFileExclusive(manifestPath,
		                        encoded.empty() ? NULL : &encoded[0],
		                        encoded.size(),
		                        options.durable,
		                        error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		if (options.durable)
		{
			if (!fsyncPath(keysPath, error) ||
			    !fsyncPath(stagingPath, error))
			{
				return errorResult(Status::IoError, error,
				                   elapsedMicros(start));
			}
		}

		return Result();
	}

	Result publish(const std::string& stagingPath,
	               const std::string& generation,
	               const std::string& parent,
	               const Clock::time_point& start,
	               Result& result)
	{
		std::string error;
		const std::string generationsPath = joinPath(root, GENERATIONS_DIR);
		const std::string generationPath =
			joinPath(generationsPath, generation);

		if (elapsedExceeded(start, options.maxRotationLatency))
		{
			(void) removeTree(stagingPath);
			return errorResult(Status::LatencyExceeded,
			                   "rotation budget expired before publication",
			                   elapsedMicros(start));
		}

		if (rename(stagingPath.c_str(), generationPath.c_str()) != 0)
		{
			error = std::string("rename generation into place: ") +
			        std::strerror(errno);
			(void) removeTree(stagingPath);
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		if (options.durable && !fsyncPath(generationsPath, error))
		{
			(void) removeTree(generationPath);
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		const std::string currentPath = joinPath(root, CURRENT_LINK);
		const std::string target = GENERATIONS_DIR + "/" + generation;
		bool replaced = false;
		if (!replaceSymlink(target, currentPath, error, replaced))
		{
			(void) removeTree(generationPath);
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		if (options.durable && !fsyncPath(root, error))
		{
			if (parent.empty())
			{
				(void) unlink(currentPath.c_str());
			}
			else
			{
				std::string restoreError;
				bool restored = false;
				(void) replaceSymlink(GENERATIONS_DIR + "/" + parent,
				                      currentPath, restoreError, restored);
			}
			(void) fsyncPath(root, error);
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		result.status = Status::Ok;
		result.generation = generation;
		result.previousGeneration = parent;
		result.committed = replaced;
		result.latencyMicros = elapsedMicros(start);
		return result;
	}

	Result rotate(const std::vector<KeyRecord>& keys,
	              const std::string& expectedGeneration,
	              const Clock::time_point& start,
	              bool requireEmpty = false)
	{
		std::string error;
		if (!prepare(error))
		{
			return errorResult(Status::IoError, error, elapsedMicros(start));
		}

		std::string validationError;
		if (!validateKeys(keys, options, validationError))
		{
			return errorResult(Status::InvalidArgument, validationError,
			                   elapsedMicros(start));
		}

		RotationLock lock;
		if (!lock.acquire(root, lockDeadline(start, options), error))
		{
			return errorResult(Status::LockTimeout, error,
			                   elapsedMicros(start));
		}
		cleanupStaging(root);

		if (elapsedExceeded(start, options.maxRotationLatency))
		{
			return errorResult(Status::LatencyExceeded,
			                   "rotation budget expired before the lock was acquired",
			                   elapsedMicros(start));
		}

		std::string parent;
		unsigned long long parentRevision = 0;
		const std::string currentPath = joinPath(root, CURRENT_LINK);
		if (requireEmpty && pathExists(currentPath))
		{
			return errorResult(Status::Conflict,
			                   "CURRENT already exists",
			                   elapsedMicros(start));
		}
		if (pathExists(currentPath))
		{
			Result currentResult = this->currentResult(start, parent);
			if (!currentResult.ok()) return currentResult;
			if (!expectedGeneration.empty() && expectedGeneration != parent)
			{
				return errorResult(Status::Conflict,
				                   "CURRENT changed since the caller read it",
				                   elapsedMicros(start));
			}

			Manifest parentManifest;
			Result manifestResult = readManifest(parent, parentManifest, start);
			if (!manifestResult.ok()) return manifestResult;
			parentRevision = parentManifest.revision;
		}
		else if (!expectedGeneration.empty())
		{
			return errorResult(Status::Conflict,
			                   "CURRENT does not exist",
			                   elapsedMicros(start));
		}

		const std::string generation = generationId();
		std::string stagingPath;
		Manifest candidate;
		Result stageResult = writeGeneration(keys, generation, parent,
		                                     parentRevision + 1, start,
		                                     stagingPath, candidate);
		if (!stageResult.ok())
		{
			(void) removeTree(stagingPath);
			return stageResult;
		}

		if (options.validator)
		{
			std::string rejection;
			bool accepted = false;
			try
			{
				accepted = options.validator(keys, rejection);
			}
			catch (...)
			{
				rejection = "validator threw an exception";
				accepted = false;
			}

			if (!accepted)
			{
				(void) removeTree(stagingPath);
				if (rejection.empty()) rejection = "validator rejected the candidate";
				return errorResult(Status::ValidationRejected, rejection,
				                   elapsedMicros(start));
			}
		}

		Result result;
		return publish(stagingPath, generation, parent, start, result);
	}

	std::string root;
	Options options;
};

Manager::Manager(const Options& options) : impl(new Impl(options))
{
}

Manager::~Manager()
{
}

const Options& Manager::options() const
{
	return impl->options;
}

Result Manager::initialize()
{
	static const std::vector<KeyRecord> empty;
	return initialize(empty);
}

Result Manager::initialize(const std::vector<KeyRecord>& initialKeys)
{
	const Clock::time_point start = Clock::now();
	return impl->rotate(initialKeys, std::string(), start, true);
}

Result Manager::rotate(const std::vector<KeyRecord>& keys,
                       const std::string& expectedGeneration)
{
	const Clock::time_point start = Clock::now();
	return impl->rotate(keys, expectedGeneration, start);
}

ReadResult Manager::read()
{
	const Clock::time_point start = Clock::now();
	ReadResult result;
	std::string error;
	if (!impl->prepare(error))
	{
		result.status = Status::IoError;
		result.detail = error;
		result.latencyMicros = elapsedMicros(start);
		return result;
	}

	std::string generation;
	Result currentResult = impl->currentResult(start, generation);
	if (!currentResult.ok())
	{
		result.status = currentResult.status;
		result.detail = currentResult.detail;
		result.latencyMicros = elapsedMicros(start);
		return result;
	}

	Result loadResult = impl->loadSnapshot(generation, result, start);
	if (!loadResult.ok())
	{
		result.status = loadResult.status;
		result.detail = loadResult.detail;
		result.latencyMicros = elapsedMicros(start);
		return result;
	}

	result.generation = result.snapshot.generation;
	result.previousGeneration = result.snapshot.parentGeneration;
	result.committed = false;
	result.status = Status::Ok;
	result.latencyMicros = elapsedMicros(start);
	return result;
}

Result Manager::verify()
{
	const Clock::time_point start = Clock::now();
	std::string error;
	if (!impl->prepare(error))
	{
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	std::string generation;
	Result currentResult = impl->currentResult(start, generation);
	if (!currentResult.ok()) return currentResult;

	ReadResult loaded;
	Result loadResult = impl->loadSnapshot(generation, loaded, start);
	if (!loadResult.ok()) return loadResult;

	Result result;
	result.generation = generation;
	result.previousGeneration = loaded.snapshot.parentGeneration;
	result.committed = false;
	result.latencyMicros = elapsedMicros(start);
	return result;
}

Result Manager::current(std::string& generation)
{
	const Clock::time_point start = Clock::now();
	Result result;
	std::string error;
	if (!impl->prepare(error))
	{
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	Result currentResult = impl->currentResult(start, generation);
	if (!currentResult.ok()) return currentResult;

	result.status = Status::Ok;
	result.generation = generation;
	result.committed = false;
	result.latencyMicros = elapsedMicros(start);
	return result;
}

Result Manager::rollback(const std::string& generation)
{
	const Clock::time_point start = Clock::now();
	std::string error;
	if (!impl->prepare(error))
	{
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	RotationLock lock;
	if (!lock.acquire(impl->root,
	                  lockDeadline(start, impl->options), error))
	{
		return errorResult(Status::LockTimeout, error, elapsedMicros(start));
	}

	std::string currentGeneration;
	Result currentResult = impl->currentResult(start, currentGeneration);
	if (!currentResult.ok()) return currentResult;

	Manifest currentManifest;
	Result manifestResult =
		impl->readManifest(currentGeneration, currentManifest, start);
	if (!manifestResult.ok()) return manifestResult;

	const std::string target = generation.empty() ?
		currentManifest.parentGeneration : generation;
	if (target.empty())
	{
		return errorResult(Status::NotFound,
		                   "the active generation has no parent",
		                   elapsedMicros(start));
	}
	if (!validGenerationName(target))
	{
		return errorResult(Status::InvalidArgument,
		                   "invalid rollback generation",
		                   elapsedMicros(start));
	}
	if (!isDirectory(joinPath(joinPath(impl->root, GENERATIONS_DIR), target)))
	{
		return errorResult(Status::NotFound,
		                   "rollback generation is not retained",
		                   elapsedMicros(start));
	}

	ReadResult targetSnapshot;
	Result targetResult = impl->loadSnapshot(target, targetSnapshot, start);
	if (!targetResult.ok()) return targetResult;

	if (target == currentGeneration)
	{
		Result result;
		result.generation = target;
		result.previousGeneration = currentGeneration;
		result.latencyMicros = elapsedMicros(start);
		return result;
	}

	const std::string currentPath = joinPath(impl->root, CURRENT_LINK);
	bool replaced = false;
	if (!replaceSymlink(GENERATIONS_DIR + "/" + target,
	                    currentPath, error, replaced))
	{
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	if (impl->options.durable && !fsyncPath(impl->root, error))
	{
		bool restored = false;
		std::string restoreError;
		(void) replaceSymlink(GENERATIONS_DIR + "/" + currentGeneration,
		                      currentPath, restoreError, restored);
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	Result result;
	result.generation = target;
	result.previousGeneration = currentGeneration;
	result.committed = replaced;
	result.latencyMicros = elapsedMicros(start);
	return result;
}

Result Manager::listGenerations(std::vector<std::string>& generations)
{
	const Clock::time_point start = Clock::now();
	std::string error;
	if (!impl->prepare(error))
	{
		return errorResult(Status::IoError, error, elapsedMicros(start));
	}

	const std::string path = joinPath(impl->root, GENERATIONS_DIR);
	DIR* directory = opendir(path.c_str());
	if (directory == NULL)
	{
		return errorResult(Status::IoError,
		                   std::string("opendir ") + path + ": " +
		                   std::strerror(errno),
		                   elapsedMicros(start));
	}

	std::vector<std::string> found;
	struct dirent* entry = NULL;
	while ((entry = readdir(directory)) != NULL)
	{
		if (!validGenerationName(entry->d_name)) continue;
		const std::string generationPath = joinPath(path, entry->d_name);
		if (!isDirectory(generationPath)) continue;
		if (!isRegularFile(joinPath(generationPath, MANIFEST_FILE))) continue;
		found.push_back(entry->d_name);
	}
	closedir(directory);

	std::sort(found.begin(), found.end());
	generations.swap(found);

	Result result;
	result.committed = false;
	result.latencyMicros = elapsedMicros(start);
	return result;
}

} // namespace keyrotation
} // namespace softhsm
