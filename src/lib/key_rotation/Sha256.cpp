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

#include "Sha256.h"

#include <cstring>

namespace softhsm {
namespace keyrotation {
namespace detail {

namespace {

const std::uint32_t K[64] = {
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

inline std::uint32_t rotateRight(std::uint32_t value, unsigned int bits)
{
	return (value >> bits) | (value << (32u - bits));
}

inline std::uint32_t readBigEndian(const unsigned char* data)
{
	return (static_cast<std::uint32_t>(data[0]) << 24) |
	       (static_cast<std::uint32_t>(data[1]) << 16) |
	       (static_cast<std::uint32_t>(data[2]) << 8) |
	       static_cast<std::uint32_t>(data[3]);
}

inline void writeBigEndian(unsigned char* data, std::uint32_t value)
{
	data[0] = static_cast<unsigned char>(value >> 24);
	data[1] = static_cast<unsigned char>(value >> 16);
	data[2] = static_cast<unsigned char>(value >> 8);
	data[3] = static_cast<unsigned char>(value);
}

} // namespace

Sha256::Sha256() : bitCount(0), bufferSize(0)
{
	state[0] = 0x6a09e667u;
	state[1] = 0xbb67ae85u;
	state[2] = 0x3c6ef372u;
	state[3] = 0xa54ff53au;
	state[4] = 0x510e527fu;
	state[5] = 0x9b05688cu;
	state[6] = 0x1f83d9abu;
	state[7] = 0x5be0cd19u;
	std::memset(buffer, 0, sizeof(buffer));
}

void Sha256::transform(const unsigned char block[64])
{
	std::uint32_t w[64];

	for (unsigned int i = 0; i < 16; ++i)
	{
		w[i] = readBigEndian(block + i * 4);
	}

	for (unsigned int i = 16; i < 64; ++i)
	{
		const std::uint32_t s0 = rotateRight(w[i - 15], 7) ^
		                         rotateRight(w[i - 15], 18) ^
		                         (w[i - 15] >> 3);
		const std::uint32_t s1 = rotateRight(w[i - 2], 17) ^
		                         rotateRight(w[i - 2], 19) ^
		                         (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	std::uint32_t a = state[0];
	std::uint32_t b = state[1];
	std::uint32_t c = state[2];
	std::uint32_t d = state[3];
	std::uint32_t e = state[4];
	std::uint32_t f = state[5];
	std::uint32_t g = state[6];
	std::uint32_t h = state[7];

	for (unsigned int i = 0; i < 64; ++i)
	{
		const std::uint32_t s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^
		                         rotateRight(e, 25);
		const std::uint32_t ch = (e & f) ^ ((~e) & g);
		const std::uint32_t temp1 = h + s1 + ch + K[i] + w[i];
		const std::uint32_t s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^
		                         rotateRight(a, 22);
		const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		const std::uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
	state[5] += f;
	state[6] += g;
	state[7] += h;
}

void Sha256::update(const void* data, std::size_t size)
{
	const unsigned char* input = static_cast<const unsigned char*>(data);
	bitCount += static_cast<std::uint64_t>(size) * 8u;

	while (size > 0)
	{
		const std::size_t room = sizeof(buffer) - bufferSize;
		const std::size_t take = size < room ? size : room;

		std::memcpy(buffer + bufferSize, input, take);
		bufferSize += take;
		input += take;
		size -= take;

		if (bufferSize == sizeof(buffer))
		{
			transform(buffer);
			bufferSize = 0;
		}
	}
}

void Sha256::finish(std::array<unsigned char, 32>& digest)
{
	const std::uint64_t originalBitCount = bitCount;
	const unsigned char marker = 0x80;
	update(&marker, 1);

	const unsigned char zero = 0;
	while (bufferSize != 56)
	{
		update(&zero, 1);
	}

	unsigned char length[8];
	for (unsigned int i = 0; i < 8; ++i)
	{
		length[7 - i] = static_cast<unsigned char>(originalBitCount >> (i * 8));
	}
	update(length, sizeof(length));

	for (unsigned int i = 0; i < 8; ++i)
	{
		writeBigEndian(&digest[i * 4], state[i]);
	}
}

std::array<unsigned char, 32> Sha256::hash(const void* data, std::size_t size)
{
	Sha256 sha;
	sha.update(data, size);
	std::array<unsigned char, 32> digest;
	sha.finish(digest);
	return digest;
}

bool constantTimeEqual(const unsigned char* lhs, const unsigned char* rhs,
                       std::size_t size)
{
	unsigned char difference = 0;
	for (std::size_t i = 0; i < size; ++i)
	{
		difference |= static_cast<unsigned char>(lhs[i] ^ rhs[i]);
	}
	return difference == 0;
}

} // namespace detail
} // namespace keyrotation
} // namespace softhsm
