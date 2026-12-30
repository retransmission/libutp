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

#include <stdint.h>
#include <string.h>

#include "utp_hash.h"

uint32_t utp_hash_mem(const void *keyp, size_t keysize)
{
	const uint8_t *p = static_cast<const uint8_t *>(keyp);
	uint32_t hash = 0;
	while (keysize >= sizeof(uint32_t)) {
		uint32_t word;
		memcpy(&word, p, sizeof word);
		hash ^= word;
		p += sizeof(uint32_t);
		hash = (hash << 13) | (hash >> 19);
		keysize -= sizeof(uint32_t);
	}
	while (keysize != 0) {
		hash ^= *p++;
		hash = (hash << 8) | (hash >> 24);
		keysize--;
	}
	return hash;
}
