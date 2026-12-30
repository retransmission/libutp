/*
 * Copyright (c) 2010-2013 BitTorrent, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <initializer_list>

#include "utp_hash.h"

static inline uint64_t rotl(uint64_t x, int bits)
{
	return (x << bits) | (x >> (64 - bits));
}

// https://www.aumasson.jp/siphash/siphash.pdf: one round for each word, three to finish.
uint64_t utp_siphash(const HashSecret &secret, uint64_t w0, uint64_t w1, uint64_t w2)
{
	uint64_t v0 = secret.k0 ^ 0x736f6d6570736575ULL;
	uint64_t v1 = secret.k1 ^ 0x646f72616e646f6dULL;
	uint64_t v2 = secret.k0 ^ 0x6c7967656e657261ULL;
	uint64_t v3 = secret.k1 ^ 0x7465646279746573ULL;

	const auto round = [&]() {
		v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
		v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
		v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
		v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
	};

	// the last word holds the input length in its top byte
	for (const uint64_t word : { w0, w1, w2, uint64_t(24) << 56 }) {
		v3 ^= word;
		round();
		v0 ^= word;
	}
	v2 ^= 0xff;
	round();
	round();
	round();
	return v0 ^ v1 ^ v2 ^ v3;
}
