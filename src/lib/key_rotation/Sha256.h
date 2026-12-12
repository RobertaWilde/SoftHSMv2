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

#ifndef _SOFTHSM_KEYROTATION_SHA256_H
#define _SOFTHSM_KEYROTATION_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>

#if defined(_WIN32) && defined(SOFTHSM_KEYROTATION_SHARED) && defined(SOFTHSM_KEYROTATION_BUILD)
#define SOFTHSM_KEYROTATION_INTERNAL __declspec(dllexport)
#elif defined(__GNUC__) && __GNUC__ >= 4
#define SOFTHSM_KEYROTATION_INTERNAL __attribute__((visibility("default")))
#else
#define SOFTHSM_KEYROTATION_INTERNAL
#endif

namespace softhsm {
namespace keyrotation {
namespace detail {

class SOFTHSM_KEYROTATION_INTERNAL Sha256
{
public:
	Sha256();

	void update(const void* data, std::size_t size);
	void finish(std::array<unsigned char, 32>& digest);

	static std::array<unsigned char, 32> hash(const void* data, std::size_t size);

private:
	void transform(const unsigned char block[64]);

	std::uint32_t state[8];
	std::uint64_t bitCount;
	unsigned char buffer[64];
	std::size_t bufferSize;
};

SOFTHSM_KEYROTATION_INTERNAL bool constantTimeEqual(
	const unsigned char* lhs, const unsigned char* rhs, std::size_t size);

} // namespace detail
} // namespace keyrotation
} // namespace softhsm

#endif // !_SOFTHSM_KEYROTATION_SHA256_H
