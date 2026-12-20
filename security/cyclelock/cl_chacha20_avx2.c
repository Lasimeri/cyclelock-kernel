// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock Kernel AVX2 8-Block (512 B/iter) ChaCha20 Engine
 * Compiled solely with CC_FLAGS_FPU + -mavx2 and invoked strictly inside
 * kernel_fpu_begin() / kernel_fpu_end(). Zero libc / external headers.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include "cl_internal.h"

typedef u32 cl_v8u32 __attribute__((vector_size(32), aligned(32)));
typedef u8  cl_v32u8 __attribute__((vector_size(32), aligned(32)));

static inline u32 load32_le_u(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline cl_v8u32 v_rotl16(cl_v8u32 v)
{
	return (v << 16) | (v >> 16);
}

static inline cl_v8u32 v_rotl12(cl_v8u32 v)
{
	return (v << 12) | (v >> 20);
}

static inline cl_v8u32 v_rotl8(cl_v8u32 v)
{
	return (v << 8) | (v >> 24);
}

static inline cl_v8u32 v_rotl7(cl_v8u32 v)
{
	return (v << 7) | (v >> 25);
}

#define V8_QR(a, b, c, d) do {			\
	(a) = (a) + (b); (d) = (d) ^ (a); (d) = v_rotl16(d); \
	(c) = (c) + (d); (b) = (b) ^ (c); (b) = v_rotl12(b); \
	(a) = (a) + (b); (d) = (d) ^ (a); (d) = v_rotl8(d);  \
	(c) = (c) + (d); (b) = (b) ^ (c); (b) = v_rotl7(b);  \
} while (0)

static inline cl_v8u32 v_set1(u32 x)
{
	cl_v8u32 v = { x, x, x, x, x, x, x, x };
	return v;
}

static void store_8blocks(const cl_v8u32 s[16], u8 out[512])
{
	u32 tmp[16][8] __aligned(32);
	int w, blk;

	for (w = 0; w < 16; w++)
		memcpy(tmp[w], &s[w], 32);

	for (blk = 0; blk < 8; blk++) {
		u8 *dst = out + (size_t)blk * 64U;

		for (w = 0; w < 16; w++) {
			u32 v = tmp[w][blk];

			dst[w * 4 + 0] = (u8)v;
			dst[w * 4 + 1] = (u8)(v >> 8);
			dst[w * 4 + 2] = (u8)(v >> 16);
			dst[w * 4 + 3] = (u8)(v >> 24);
		}
	}
	memzero_explicit(tmp, sizeof(tmp));
}

void cl_chacha20_8blocks_avx2(const u8 key[32], u32 counter,
			      const u8 nonce[12], u8 out[512])
{
	const cl_v8u32 c_off = { 0, 1, 2, 3, 4, 5, 6, 7 };
	cl_v8u32 k[16], v[16];
	int i;

	k[0]  = v_set1(0x61707865U);
	k[1]  = v_set1(0x3320646eU);
	k[2]  = v_set1(0x79622d32U);
	k[3]  = v_set1(0x6b206574U);
	for (i = 0; i < 8; i++)
		k[4 + i] = v_set1(load32_le_u(key + (size_t)i * 4U));
	k[12] = v_set1(counter) + c_off;
	for (i = 0; i < 3; i++)
		k[13 + i] = v_set1(load32_le_u(nonce + (size_t)i * 4U));

	for (i = 0; i < 16; i++)
		v[i] = k[i];

	for (i = 0; i < 10; i++) {
		V8_QR(v[0], v[4], v[8],  v[12]);
		V8_QR(v[1], v[5], v[9],  v[13]);
		V8_QR(v[2], v[6], v[10], v[14]);
		V8_QR(v[3], v[7], v[11], v[15]);
		V8_QR(v[0], v[5], v[10], v[15]);
		V8_QR(v[1], v[6], v[11], v[12]);
		V8_QR(v[2], v[7], v[8],  v[13]);
		V8_QR(v[3], v[4], v[9],  v[14]);
	}
	for (i = 0; i < 16; i++)
		v[i] = v[i] + k[i];

	store_8blocks(v, out);
	memzero_explicit(v, sizeof(v));
	memzero_explicit(k, sizeof(k));
}

void cl_chacha20_xor_page_avx2(const u8 key[32], u32 counter,
			       const u8 nonce[12], u8 page_buf[4096])
{
	u8 ks[512] __aligned(32);
	size_t off, j;

	for (off = 0; off < 4096U; off += 512U) {
		cl_chacha20_8blocks_avx2(key, counter, nonce, ks);
		counter += 8U;
		for (j = 0; j < 512U; j += 32U) {
			cl_v32u8 a, b;

			memcpy(&a, page_buf + off + j, 32);
			memcpy(&b, ks + j, 32);
			a ^= b;
			memcpy(page_buf + off + j, &a, 32);
		}
	}
	memzero_explicit(ks, sizeof(ks));
}
