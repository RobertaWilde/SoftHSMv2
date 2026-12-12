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

#ifndef _SOFTHSM_KEYROTATION_H
#define _SOFTHSM_KEYROTATION_H

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#if defined(_WIN32) && defined(SOFTHSM_KEYROTATION_SHARED) && defined(SOFTHSM_KEYROTATION_BUILD)
#define SOFTHSM_KEYROTATION_EXPORT __declspec(dllexport)
#elif defined(_WIN32) && defined(SOFTHSM_KEYROTATION_SHARED)
#define SOFTHSM_KEYROTATION_EXPORT __declspec(dllimport)
#elif defined(__GNUC__) && __GNUC__ >= 4
#define SOFTHSM_KEYROTATION_EXPORT __attribute__((visibility("default")))
#else
#define SOFTHSM_KEYROTATION_EXPORT
#endif

namespace softhsm {
namespace keyrotation {

// A key record is intentionally storage-neutral. The key service can map a
// PKCS#11 object, a wrapped key blob, or an opaque key-service record to it.
struct KeyRecord
{
	std::string id;
	std::string keyType;
	std::string label;
	std::vector<unsigned char> payload;
	unsigned long long version;

	KeyRecord() : version(0) {}
};

enum class Status
{
	Ok = 0,
	InvalidArgument,
	NotFound,
	LockTimeout,
	Conflict,
	CorruptState,
	IntegrityFailure,
	LatencyExceeded,
	ValidationRejected,
	IoError,
	InternalError
};

SOFTHSM_KEYROTATION_EXPORT const char* statusName(Status status);
SOFTHSM_KEYROTATION_EXPORT const char* statusDescription(Status status);

struct Options
{
	// The state root must reside on a filesystem shared by all replicas and
	// must provide POSIX rename(2) and flock(2) semantics.
	std::string stateRoot;

	// End-to-end budget for one rotation, including lock acquisition and
	// durable publication. A rotation that cannot start publishing before
	// this deadline is rejected without changing CURRENT.
	std::chrono::milliseconds maxRotationLatency;

	// Maximum time to wait for another local thread or replica to finish.
	std::chrono::milliseconds lockTimeout;

	std::size_t maxKeyCount;
	std::size_t maxKeyBytes;
	std::size_t maxTotalBytes;
	std::size_t maxManifestBytes;

	// When true (the default), files and directories are fsync'ed before the
	// new generation and CURRENT become visible. Disable only for tests or
	// ephemeral stores.
	bool durable;

	// Optional service-side probe. It runs after all new files have been
	// written and validated, but before CURRENT is switched. Returning false
	// (or an empty detail only) rejects the candidate generation and the old
	// generation remains active.
	std::function<bool(const std::vector<KeyRecord>&, std::string&)> validator;

	Options()
		: maxRotationLatency(200),
		  lockTimeout(200),
		  maxKeyCount(100000),
		  maxKeyBytes(64u * 1024u * 1024u),
		  maxTotalBytes(1024u * 1024u * 1024u),
		  maxManifestBytes(64u * 1024u * 1024u),
		  durable(true)
	{
	}
};

struct SnapshotInfo
{
	std::string generation;
	std::string parentGeneration;
	unsigned long long revision;
	unsigned long long keyCount;
	unsigned long long payloadBytes;
	unsigned long long createdAtNs;

	SnapshotInfo()
		: revision(0), keyCount(0), payloadBytes(0), createdAtNs(0)
	{
	}
};

struct Result
{
	Status status;
	std::string detail;
	std::string generation;
	std::string previousGeneration;
	unsigned long long latencyMicros;
	bool committed;

	Result()
		: status(Status::Ok), latencyMicros(0), committed(false)
	{
	}

	bool ok() const
	{
		return status == Status::Ok;
	}
};

struct ReadResult : public Result
{
	SnapshotInfo snapshot;
	std::vector<KeyRecord> keys;
};

// The manager is stateless apart from the shared state root. It is safe to
// use one instance from multiple threads and to use multiple instances from
// multiple processes or replicas against the same root.
class SOFTHSM_KEYROTATION_EXPORT Manager
{
public:
	explicit Manager(const Options& options);
	~Manager();

	Manager(const Manager&) = delete;
	Manager& operator=(const Manager&) = delete;

	// Create the first empty generation. Fails with Conflict if CURRENT
	// already exists.
	Result initialize();
	Result initialize(const std::vector<KeyRecord>& initialKeys);

	// Create and atomically publish a complete replacement snapshot.
	//
	// expectedGeneration is an optional compare-and-swap token. If non-empty,
	// the rotation is rejected with Conflict unless CURRENT still names that
	// generation. The empty string means "rotate from the current snapshot".
	Result rotate(const std::vector<KeyRecord>& keys,
	              const std::string& expectedGeneration = std::string());

	// Read a complete, internally consistent snapshot. The returned keys are
	// replaced only after every record has passed validation.
	ReadResult read();

	// Verify CURRENT and every file in the referenced generation.
	Result verify();

	// Return the generation currently named by CURRENT.
	Result current(std::string& generation);

	// Atomically switch CURRENT back to a retained generation. If generation
	// is empty, the parent recorded by the active generation is used.
	Result rollback(const std::string& generation = std::string());

	// List retained, fully published generations.
	Result listGenerations(std::vector<std::string>& generations);

	const Options& options() const;

private:
	class Impl;
	std::unique_ptr<Impl> impl;
};

} // namespace keyrotation
} // namespace softhsm

#endif // !_SOFTHSM_KEYROTATION_H
