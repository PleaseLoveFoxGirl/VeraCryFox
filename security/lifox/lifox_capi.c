// SPDX-License-Identifier: GPL-2.0-only
/* Thin C API for the Tkinter front end (loaded through ctypes).
 * Every function returns 0 on success and a negative errno-style code on
 * failure; buffers are caller-owned and lengths are explicit. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "lifox_security.h"
#include "lifox_math.h"

int lifox_py_selftest(void)
{
	return lifox_selftest();
}

int lifox_py_version(void)
{
	return 0x00010000; /* 0.1.0 */
}

int lifox_py_aead_seal(const uint8_t *key, const uint8_t *nonce,
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *pt, size_t ptlen,
		       uint8_t *out, size_t cap, size_t *outlen)
{
	if (!key || !nonce || (!ad && adlen) || (!pt && ptlen) || !out || !outlen)
		return -1;
	if (cap < ptlen + 16)
		return -2;
	if (lifox_aead_encrypt(key, nonce, ad, adlen, pt, ptlen, out,
			       out + ptlen))
		return -3;
	*outlen = ptlen + 16;
	return 0;
}

int lifox_py_aead_open(const uint8_t *key, const uint8_t *nonce,
		       const uint8_t *ad, size_t adlen,
		       const uint8_t *in, size_t inlen,
		       uint8_t *pt, size_t cap, size_t *ptlen)
{
	if (!key || !nonce || (!ad && adlen) || !in || !pt || !ptlen || inlen < 16)
		return -1;
	if (cap < inlen - 16)
		return -2;
	if (lifox_aead_decrypt(key, nonce, ad, adlen, in, inlen - 16,
			       in + inlen - 16, pt))
		return -4; /* authentication failure */
	*ptlen = inlen - 16;
	return 0;
}

int lifox_py_pfr_health(const uint8_t *data, size_t len)
{
	if (!data)
		return -1;
	return lifox_pfr_health(data, len);
}

uint64_t lifox_py_pfr_energy(const uint8_t *data, size_t len)
{
	if (!data)
		return 0;
	return lifox_pfr_energy(data, len);
}

/* Compact 60-byte integrity summary: chunk(4) len(8) leaves(4) s0..s2(12) root(32) */
int lifox_py_integrity_digest(const uint8_t *data, size_t len,
			      uint32_t chunk, uint8_t out[60])
{
	lifox_regularity d;
	uint8_t *p = out;

	if (!data || !out || !chunk)
		return -1;
	if (lifox_integrity_public_digest(data, len, chunk, &d))
		return -2;
	memcpy(p, &d.chunk, 4); p += 4;
	memcpy(p, &d.len, 8); p += 8;
	memcpy(p, &d.leaves, 4); p += 4;
	memcpy(p, &d.s0, 4); p += 4;
	memcpy(p, &d.s1, 4); p += 4;
	memcpy(p, &d.s2, 4); p += 4;
	memcpy(p, d.root, 32);
	return 0;
}

int lifox_py_integrity_verify(const uint8_t *data, size_t len,
			      uint32_t chunk, const uint8_t summary[60],
			      size_t *damage_offset)
{
	lifox_regularity d;
	const uint8_t *p = summary;
	int rc;

	if (!data || !summary || !chunk)
		return -1;
	memset(&d, 0, sizeof(d));
	memcpy(&d.chunk, p, 4); p += 4;
	memcpy(&d.len, p, 8); p += 8;
	memcpy(&d.leaves, p, 4); p += 4;
	memcpy(&d.s0, p, 4); p += 4;
	memcpy(&d.s1, p, 4); p += 4;
	memcpy(&d.s2, p, 4); p += 4;
	memcpy(d.root, p, 32);
	if (d.chunk != chunk)
		return -3;
	rc = lifox_integrity_public_verify(data, len, &d, damage_offset);
	return rc; /* 0 = intact, -2 = damaged, -1 = error */
}

int lifox_py_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	if (!out)
		return -1;
	lifox_sha256(data, len, out);
	return 0;
}
