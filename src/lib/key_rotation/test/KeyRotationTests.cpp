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
#include <dirent.h>
#include <fcntl.h>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace softhsm::keyrotation;

namespace {

int checks = 0;
int failures = 0;

std::string joinPath(const std::string& left, const std::string& right)
{
	if (left.empty()) return right;
	if (left[left.size() - 1] == '/') return left + right;
	return left + "/" + right;
}

bool removeTree(const std::string& path)
{
	struct stat st;
	if (lstat(path.c_str(), &st) != 0) return errno == ENOENT;
	if (!S_ISDIR(st.st_mode)) return unlink(path.c_str()) == 0;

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

class TempDir
{
public:
	TempDir()
	{
		char pattern[] = "/tmp/key-rotation-test.XXXXXX";
		char* created = mkdtemp(pattern);
		if (created != NULL) directory = created;
	}

	~TempDir()
	{
		if (!directory.empty()) removeTree(directory);
	}

	const std::string& path() const { return directory; }

private:
	std::string directory;
};

void check(bool condition, const std::string& message)
{
	++checks;
	if (!condition)
	{
		++failures;
		std::cerr << "FAIL: " << message << "\n";
	}
}

std::string hex(const unsigned char* data, std::size_t size)
{
	static const char digits[] = "0123456789abcdef";
	std::string output;
	for (std::size_t i = 0; i < size; ++i)
	{
		output.push_back(digits[data[i] >> 4]);
		output.push_back(digits[data[i] & 0x0f]);
	}
	return output;
}

std::string shaHex(const std::string& value)
{
	const std::array<unsigned char, 32> digest =
		detail::Sha256::hash(value.data(), value.size());
	return hex(digest.data(), digest.size());
}

std::vector<KeyRecord> keySet(const std::string& marker, std::size_t count)
{
	std::vector<KeyRecord> keys;
	for (std::size_t i = 0; i < count; ++i)
	{
		std::ostringstream id;
		id << "key-" << i;
		std::ostringstream payload;
		payload << marker << ":key-" << i << ":" << (i * 17 + marker.size());
		const std::string payloadText = payload.str();

		KeyRecord key;
		key.id = id.str();
		key.keyType = "test";
		key.label = marker + " label";
		key.version = static_cast<unsigned long long>(i + 1);
		key.payload.assign(payloadText.begin(), payloadText.end());
		keys.push_back(key);
	}
	return keys;
}

bool equalKeySets(const std::vector<KeyRecord>& left,
                  const std::vector<KeyRecord>& right)
{
	if (left.size() != right.size()) return false;
	std::map<std::string, const KeyRecord*> byId;
	for (std::size_t i = 0; i < left.size(); ++i)
	{
		byId[left[i].id] = &left[i];
	}
	for (std::size_t i = 0; i < right.size(); ++i)
	{
		std::map<std::string, const KeyRecord*>::const_iterator it =
			byId.find(right[i].id);
		if (it == byId.end()) return false;
		const KeyRecord& other = *it->second;
		if (other.keyType != right[i].keyType ||
		    other.label != right[i].label ||
		    other.version != right[i].version ||
		    other.payload != right[i].payload)
		{
			return false;
		}
	}
	return true;
}

bool markersAreUniform(const std::vector<KeyRecord>& keys,
                       const std::vector<std::string>& allowed,
                       std::string& marker)
{
	if (keys.empty()) return false;
	marker.clear();
	for (std::size_t i = 0; i < keys.size(); ++i)
	{
		std::string current;
		for (std::size_t j = 0; j < allowed.size(); ++j)
		{
			const std::string prefix = allowed[j] + ":";
			if (keys[i].payload.size() >= prefix.size() &&
			    std::memcmp(&keys[i].payload[0], prefix.data(),
			                prefix.size()) == 0)
			{
				current = allowed[j];
				break;
			}
		}
		if (current.empty()) return false;
		if (marker.empty()) marker = current;
		if (marker != current) return false;
	}
	return true;
}

std::string currentTarget(const std::string& root)
{
	char buffer[4096];
	const ssize_t size = readlink(joinPath(root, "CURRENT").c_str(),
	                              buffer, sizeof(buffer) - 1);
	if (size < 0) return std::string();
	buffer[size] = '\0';
	return std::string(buffer);
}

bool flipByte(const std::string& path, std::size_t offset)
{
	const int fd = open(path.c_str(), O_RDWR);
	if (fd < 0) return false;
	unsigned char value = 0;
	if (pread(fd, &value, 1, static_cast<off_t>(offset)) != 1)
	{
		close(fd);
		return false;
	}
	value ^= 0x5a;
	const bool ok = pwrite(fd, &value, 1, static_cast<off_t>(offset)) == 1;
	close(fd);
	return ok;
}

std::size_t countFiles(const std::string& path)
{
	DIR* directory = opendir(path.c_str());
	if (directory == NULL) return 0;
	std::size_t count = 0;
	struct dirent* entry = NULL;
	while ((entry = readdir(directory)) != NULL)
	{
		if (std::strcmp(entry->d_name, ".") != 0 &&
		    std::strcmp(entry->d_name, "..") != 0)
		{
			++count;
		}
	}
	closedir(directory);
	return count;
}

void testSha256()
{
	check(shaHex("abc") ==
	      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	      "SHA-256 abc vector");
	check(shaHex("") ==
	      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	      "SHA-256 empty vector");
	check(shaHex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
	      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
	      "SHA-256 multi-block vector");
}

void testRoundTrip()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	Result initialized = manager.initialize();
	check(initialized.ok(), "initialize succeeds");
	check(initialized.committed, "initialize publishes an empty generation");

	ReadResult empty = manager.read();
	check(empty.ok(), "empty generation is readable");
	check(empty.keys.empty(), "empty generation has no keys");

	const std::vector<KeyRecord> first = keySet("A", 7);
	Result rotated = manager.rotate(first);
	check(rotated.ok(), "first rotation succeeds");
	check(!rotated.previousGeneration.empty(), "first rotation has a parent");

	ReadResult read = manager.read();
	check(read.ok(), "first snapshot is readable");
	check(equalKeySets(read.keys, first), "first snapshot round-trips");
	check(read.snapshot.generation == rotated.generation,
	      "read observes the published generation");

	std::string generation;
	check(manager.current(generation).ok(), "current succeeds");
	check(generation == rotated.generation, "current names the active generation");
	check(manager.verify().ok(), "verify succeeds");
}

void testServiceValidationRollback()
{
	TempDir temporary;
	std::atomic<bool> accept(true);
	Options options;
	options.stateRoot = temporary.path();
	options.validator = [&accept](const std::vector<KeyRecord>&,
	                              std::string& detail) {
		if (!accept)
		{
			detail = "signature probe failed";
			return false;
		}
		return true;
	};
	Manager manager(options);

	const std::vector<KeyRecord> first = keySet("A", 5);
	const std::vector<KeyRecord> second = keySet("B", 5);
	Result initial = manager.rotate(first);
	check(initial.ok(), "initial set publishes");

	accept = false;
	Result rejected = manager.rotate(second, initial.generation);
	check(rejected.status == Status::ValidationRejected,
	      "failed signature probe rejects the rotation");
	check(!rejected.committed, "rejected rotation does not commit");
	ReadResult afterReject = manager.read();
	check(afterReject.ok() && equalKeySets(afterReject.keys, first),
	      "old key set survives a rejected rotation");
	check(afterReject.snapshot.generation == initial.generation,
	      "rejected rotation leaves CURRENT unchanged");

	accept = true;
	Result published = manager.rotate(second, initial.generation);
	check(published.ok(), "validated rotation publishes");
	ReadResult afterPublish = manager.read();
	check(afterPublish.ok() && equalKeySets(afterPublish.keys, second),
	      "new key set is active");

	Result rolledBack = manager.rollback();
	check(rolledBack.ok(), "explicit rollback succeeds");
	ReadResult afterRollback = manager.read();
	check(afterRollback.ok() && equalKeySets(afterRollback.keys, first),
	      "explicit rollback restores the previous key set");
}

void testCompareAndSwapConflict()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	const std::vector<KeyRecord> first = keySet("A", 3);
	const std::vector<KeyRecord> second = keySet("B", 3);
	const std::vector<KeyRecord> third = keySet("C", 3);
	Result initial = manager.rotate(first);
	check(initial.ok(), "CAS test initial rotation");

	Result published = manager.rotate(second, initial.generation);
	check(published.ok(), "CAS test successful rotation");

	Result conflict = manager.rotate(third, initial.generation);
	check(conflict.status == Status::Conflict,
	      "stale expected generation is rejected");
	check(!conflict.committed, "conflict does not publish");

	ReadResult read = manager.read();
	check(read.ok() && equalKeySets(read.keys, second),
	      "conflict leaves the winning generation intact");
}

void testDuplicateAndOversizeRejected()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	options.maxKeyBytes = 64;
	Manager manager(options);

	const std::vector<KeyRecord> first = keySet("A", 2);
	Result initial = manager.rotate(first);
	check(initial.ok(), "validation test initial rotation");

	std::vector<KeyRecord> duplicate = keySet("B", 2);
	duplicate[1].id = duplicate[0].id;
	Result duplicateResult = manager.rotate(duplicate);
	check(duplicateResult.status == Status::InvalidArgument,
	      "duplicate ids are rejected");

	std::vector<KeyRecord> oversize = keySet("C", 1);
	oversize[0].payload.assign(128, 'C');
	Result oversizeResult = manager.rotate(oversize);
	check(oversizeResult.status == Status::InvalidArgument,
	      "oversize key payload is rejected");

	ReadResult read = manager.read();
	check(read.ok() && equalKeySets(read.keys, first),
	      "validation failures leave the old generation active");
}

void testLatencyBudgetRollback()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	const std::vector<KeyRecord> first = keySet("A", 2);
	Result initial = manager.rotate(first);
	check(initial.ok(), "latency test initial rotation");

	options.maxRotationLatency = std::chrono::milliseconds(1);
	options.lockTimeout = std::chrono::milliseconds(1);
	options.validator = [](const std::vector<KeyRecord>&, std::string&) {
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
		return true;
	};
	Manager bounded(options);
	Result expired = bounded.rotate(keySet("B", 2));
	check(expired.status == Status::LatencyExceeded,
	      "over-budget rotation is rejected");
	check(!expired.committed, "over-budget rotation does not commit");

	ReadResult read = manager.read();
	check(read.ok() && equalKeySets(read.keys, first),
	      "latency rejection leaves the old generation active");
}

void testHundredRotations()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	Result initial = manager.rotate(keySet("A", 12));
	check(initial.ok(), "hundred-rotation initial publish");

	unsigned long long maximumLatency = 0;
	for (int i = 0; i < 100; ++i)
	{
		const std::string marker = (i % 2 == 0) ? "B" : "A";
		Result result = manager.rotate(keySet(marker, 12));
		check(result.ok(), "rotation " + std::to_string(i) + " succeeds");
		check(result.latencyMicros <= 200000,
		      "rotation " + std::to_string(i) + " stays within 200 ms");
		maximumLatency = std::max(maximumLatency, result.latencyMicros);

		ReadResult read = manager.read();
		check(read.ok(), "snapshot after rotation " + std::to_string(i) +
		                 " is readable");
		std::string observed;
		check(markersAreUniform(read.keys, {"A", "B"}, observed),
		      "snapshot after rotation " + std::to_string(i) +
		      " is not mixed");
		check(observed == marker, "snapshot marker matches rotation " +
		                          std::to_string(i));
	}

	std::cout << "hundred_rotation_max_latency_us=" << maximumLatency << "\n";
}

void testConcurrentReaders()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager writer(options);

	const std::vector<KeyRecord> setA = keySet("A", 16);
	const std::vector<KeyRecord> setB = keySet("B", 16);
	Result initial = writer.rotate(setA);
	check(initial.ok(), "concurrent reader test initial publish");

	std::atomic<bool> done(false);
	std::atomic<int> readerErrors(0);
	std::atomic<unsigned long long> reads(0);

	std::vector<std::thread> readers;
	for (int i = 0; i < 4; ++i)
	{
		readers.push_back(std::thread([&]() {
			Manager reader(options);
			while (!done.load())
			{
				ReadResult read = reader.read();
				if (!read.ok())
				{
					++readerErrors;
					continue;
				}
				std::string marker;
				if (!markersAreUniform(read.keys, {"A", "B"}, marker))
				{
					++readerErrors;
				}
				++reads;
			}
		}));
	}

	for (int i = 0; i < 100; ++i)
	{
		Result result = writer.rotate(i % 2 == 0 ? setB : setA);
		check(result.ok(), "concurrent writer rotation " +
		                   std::to_string(i));
	}
	done = true;

	for (std::size_t i = 0; i < readers.size(); ++i)
	{
		readers[i].join();
	}

	check(readerErrors.load() == 0, "readers never observe a mixed snapshot");
	check(reads.load() > 100, "readers exercised concurrent snapshot reads");
	std::cout << "concurrent_reader_snapshots=" << reads.load() << "\n";
}

void testConcurrentWriters()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager initializer(options);
	check(initializer.rotate(keySet("I", 8)).ok(),
	      "concurrent writer initial publish");

	std::atomic<int> writerErrors(0);
	std::vector<std::thread> writers;
	for (int threadIndex = 0; threadIndex < 8; ++threadIndex)
	{
		writers.push_back(std::thread([&, threadIndex]() {
			Manager writer(options);
			for (int iteration = 0; iteration < 10; ++iteration)
			{
				std::ostringstream marker;
				marker << "W" << threadIndex << "-" << iteration;
				Result result = writer.rotate(keySet(marker.str(), 6));
				if (!result.ok())
				{
					++writerErrors;
					std::cerr << "writer error: " << statusName(result.status)
					          << " " << result.detail << "\n";
				}
			}
		}));
	}

	for (std::size_t i = 0; i < writers.size(); ++i)
	{
		writers[i].join();
	}

	check(writerErrors.load() == 0,
	      "concurrent rotations serialize without errors");

	Manager verifier(options);
	ReadResult finalRead = verifier.read();
	check(finalRead.ok(), "final concurrent snapshot is readable");
	check(finalRead.keys.size() == 6, "final concurrent snapshot is complete");

	std::set<std::string> ids;
	for (std::size_t i = 0; i < finalRead.keys.size(); ++i)
	{
		ids.insert(finalRead.keys[i].id);
	}
	check(ids.size() == 6, "final concurrent snapshot has unique keys");
}

void testProcessConcurrency()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager initializer(options);
	check(initializer.rotate(keySet("I", 6)).ok(),
	      "process concurrency initial publish");

	const int processCount = 6;
	std::cout.flush();
	std::cerr.flush();
	std::vector<pid_t> children;
	for (int processIndex = 0; processIndex < processCount; ++processIndex)
	{
		const pid_t pid = fork();
		if (pid == 0)
		{
			Options childOptions = options;
			childOptions.durable = false;
			Manager child(childOptions);
			for (int iteration = 0; iteration < 5; ++iteration)
			{
				std::ostringstream marker;
				marker << "P" << processIndex << "-" << iteration;
				Result result = child.rotate(keySet(marker.str(), 4));
				if (!result.ok()) _exit(10 + processIndex);
			}
			_exit(0);
		}
		if (pid < 0) _exit(2);
		children.push_back(pid);
	}

	for (std::size_t i = 0; i < children.size(); ++i)
	{
		int status = 0;
		check(waitpid(children[i], &status, 0) == children[i],
		      "child process was reaped");
		check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		      "concurrent process rotation succeeds");
	}

	Manager verifier(options);
	ReadResult finalRead = verifier.read();
	check(finalRead.ok(), "process-concurrent final snapshot is readable");
	check(finalRead.keys.size() == 4,
	      "process-concurrent final snapshot is complete");
}

void testProcessReaderWriter()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager initializer(options);
	check(initializer.rotate(keySet("A", 10)).ok(),
	      "process reader/writer initial publish");

	std::cout.flush();
	std::cerr.flush();
	const pid_t writerPid = fork();
	if (writerPid == 0)
	{
		Manager writer(options);
		for (int i = 0; i < 50; ++i)
		{
			const std::string marker = (i % 2 == 0) ? "B" : "A";
			if (!writer.rotate(keySet(marker, 10)).ok()) _exit(3);
		}
		_exit(0);
	}
	check(writerPid > 0, "fork a writer replica");

	Manager replica(options);
	bool writerDone = false;
	int status = 0;
	int readerErrors = 0;
	int snapshots = 0;
	while (!writerDone)
	{
		ReadResult read = replica.read();
		if (!read.ok())
		{
			++readerErrors;
		}
		else
		{
			std::string marker;
			if (!markersAreUniform(read.keys, {"A", "B"}, marker))
			{
				++readerErrors;
			}
			++snapshots;
		}

		const pid_t waited = waitpid(writerPid, &status, WNOHANG);
		writerDone = waited == writerPid;
	}

	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "writer replica process succeeds");
	check(readerErrors == 0,
	      "cross-process replica never observes a mixed snapshot");
	check(snapshots > 10,
	      "cross-process replica reads during the rotation stream");

	ReadResult finalRead = replica.read();
	check(finalRead.ok() && finalRead.keys.size() == 10,
	      "cross-process final snapshot is complete");
}

void testCorruptionDetection()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	const std::vector<KeyRecord> first = keySet("A", 4);
	Result initial = manager.rotate(first);
	check(initial.ok(), "corruption test initial publish");

	const std::string target = currentTarget(temporary.path());
	const std::string keyPath = joinPath(
		joinPath(temporary.path(), target), "keys/00000001.key");
	check(flipByte(keyPath, 3), "tamper a key file");

	ReadResult corrupted = manager.read();
	check(corrupted.status == Status::IntegrityFailure,
	      "tampered key is detected");
	check(corrupted.keys.empty(),
	      "tampered snapshot is not returned partially");
	check(!manager.verify().ok(), "verify rejects a tampered generation");

	const std::string manifestPath = joinPath(
		joinPath(temporary.path(), target), "manifest.bin");
	check(flipByte(manifestPath, 8), "tamper the manifest");
	check(manager.read().status == Status::CorruptState,
	      "tampered manifest is detected");
}

void testRetainedGenerations()
{
	TempDir temporary;
	Options options;
	options.stateRoot = temporary.path();
	Manager manager(options);

	check(manager.rotate(keySet("A", 2)).ok(), "retained initial publish");
	const std::string orphan = joinPath(
		joinPath(temporary.path(), "generations"), ".staging-orphan");
	check(mkdir(orphan.c_str(), 0700) == 0, "create an orphan staging directory");
	check(manager.rotate(keySet("B", 2)).ok(), "retained second publish");
	check(manager.rotate(keySet("C", 2)).ok(), "retained third publish");

	std::vector<std::string> generations;
	check(manager.listGenerations(generations).ok(),
	      "generation listing succeeds");
	check(generations.size() == 3, "all generations are retained");
	check(countFiles(joinPath(temporary.path(), "generations")) == 3,
	      "no staging directory remains after rotations");
}

} // namespace

int main()
{
	testSha256();
	testRoundTrip();
	testServiceValidationRollback();
	testCompareAndSwapConflict();
	testDuplicateAndOversizeRejected();
	testLatencyBudgetRollback();
	testHundredRotations();
	testConcurrentReaders();
	testConcurrentWriters();
	testProcessConcurrency();
	testProcessReaderWriter();
	testCorruptionDetection();
	testRetainedGenerations();

	if (failures != 0)
	{
		std::cerr << checks << " checks, " << failures << " failures\n";
		return 1;
	}

	std::cout << checks << " checks, 0 failures: all key rotation tests passed\n";
	return 0;
}
