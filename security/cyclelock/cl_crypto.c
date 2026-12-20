// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock In-Kernel Zero-AES Cryptographic Core
 * Pure FIPS 202 SHA3-512 + HMAC/HKDF-SHA3-512 + RFC 8439 ChaCha20-Poly1305.
 * Direct kernel port of https://github.com/Lasimeri/cyclelock-rng.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include <asm/cpufeature.h>
#include <asm/fpu/api.h>
#include "cl_internal.h"

static inline u32 cl_load32_le(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void cl_store32_le(u8 *p, u32 v)
{
	p[0] = (u8)v;
	p[1] = (u8)(v >> 8);
	p[2] = (u8)(v >> 16);
	p[3] = (u8)(v >> 24);
}

static inline u64 cl_load64_le(const u8 *p)
{
	return (u64)cl_load32_le(p) | ((u64)cl_load32_le(p + 4) << 32);
}

static inline void cl_store64_le(u8 *p, u64 v)
{
	cl_store32_le(p, (u32)v);
	cl_store32_le(p + 4, (u32)(v >> 32));
}

static inline u32 cl_rotl32(u32 v, int c)
{
	return (v << c) | (v >> (32 - c));
}

static inline u64 cl_rotl64(u64 v, int c)
{
	return (v << c) | (v >> (64 - c));
}

bool cl_ct_memeq(const u8 *a, const u8 *b, size_t len)
{
	u8 diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= (u8)(a[i] ^ b[i]);
	return diff == 0;
}

/* ---------------- FIPS 202 SHA3-512 ---------------- */

static const u64 KECCAK_RC[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
	0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
	0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
	0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
	0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
	0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
	0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const int KECCAK_ROTC[24] = {
	1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
	27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const int KECCAK_PILN[24] = {
	10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
	15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

enum { CL_SHA3_512_RATE = 72 };

static void keccak_f1600(u64 st[25])
{
	u64 bc[5], t;
	int round, i, j;

	for (round = 0; round < 24; round++) {
		for (i = 0; i < 5; i++)
			bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
		for (i = 0; i < 5; i++) {
			t = bc[(i + 4) % 5] ^ cl_rotl64(bc[(i + 1) % 5], 1);
			for (j = 0; j < 25; j += 5)
				st[j + i] ^= t;
		}
		t = st[1];
		for (i = 0; i < 24; i++) {
			j = KECCAK_PILN[i];
			bc[0] = st[j];
			st[j] = cl_rotl64(t, KECCAK_ROTC[i]);
			t = bc[0];
		}
		for (j = 0; j < 25; j += 5) {
			for (i = 0; i < 5; i++)
				bc[i] = st[j + i];
			for (i = 0; i < 5; i++)
				st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
		}
		st[0] ^= KECCAK_RC[round];
	}
}

static inline void sha3_xor_byte(u64 st[25], size_t pos, u8 val)
{
	st[pos >> 3] ^= (u64)val << ((pos & 7U) * 8U);
}

void cl_sha3_512_init(struct cl_sha3_ctx *ctx)
{
	memset(ctx->st, 0, sizeof(ctx->st));
	ctx->used = 0;
}

void cl_sha3_512_update(struct cl_sha3_ctx *ctx, const u8 *data, size_t len)
{
	if (ctx->used == 0) {
		while (len >= CL_SHA3_512_RATE) {
			int i;

			for (i = 0; i < 9; i++)
				ctx->st[i] ^= cl_load64_le(data + (size_t)i * 8U);
			keccak_f1600(ctx->st);
			data += CL_SHA3_512_RATE;
			len -= CL_SHA3_512_RATE;
		}
	}
	while (len > 0) {
		sha3_xor_byte(ctx->st, ctx->used++, *data++);
		len--;
		if (ctx->used == CL_SHA3_512_RATE) {
			keccak_f1600(ctx->st);
			ctx->used = 0;
		}
	}
}

void cl_sha3_512_final(struct cl_sha3_ctx *ctx, u8 out[64])
{
	int i;

	sha3_xor_byte(ctx->st, ctx->used, 0x06U);
	sha3_xor_byte(ctx->st, CL_SHA3_512_RATE - 1U, 0x80U);
	keccak_f1600(ctx->st);
	for (i = 0; i < 8; i++)
		cl_store64_le(out + (size_t)i * 8U, ctx->st[i]);
	memzero_explicit(ctx, sizeof(*ctx));
}

void cl_sha3_512(const u8 *data, size_t len, u8 out[64])
{
	struct cl_sha3_ctx ctx;

	cl_sha3_512_init(&ctx);
	cl_sha3_512_update(&ctx, data, len);
	cl_sha3_512_final(&ctx, out);
}

void cl_hmac_sha3_512(const u8 *key, size_t key_len,
		      const u8 *msg, size_t msg_len, u8 out[64])
{
	u8 k0[CL_SHA3_512_RATE], pad[CL_SHA3_512_RATE], inner[64];
	struct cl_sha3_ctx ctx;
	size_t i;

	memset(k0, 0, sizeof(k0));
	if (key_len > CL_SHA3_512_RATE)
		cl_sha3_512(key, key_len, k0);
	else if (key_len > 0)
		memcpy(k0, key, key_len);

	for (i = 0; i < CL_SHA3_512_RATE; i++)
		pad[i] = k0[i] ^ 0x36U;
	cl_sha3_512_init(&ctx);
	cl_sha3_512_update(&ctx, pad, CL_SHA3_512_RATE);
	if (msg_len > 0)
		cl_sha3_512_update(&ctx, msg, msg_len);
	cl_sha3_512_final(&ctx, inner);

	for (i = 0; i < CL_SHA3_512_RATE; i++)
		pad[i] = k0[i] ^ 0x5cU;
	cl_sha3_512_init(&ctx);
	cl_sha3_512_update(&ctx, pad, CL_SHA3_512_RATE);
	cl_sha3_512_update(&ctx, inner, 64);
	cl_sha3_512_final(&ctx, out);

	memzero_explicit(k0, sizeof(k0));
	memzero_explicit(pad, sizeof(pad));
	memzero_explicit(inner, sizeof(inner));
}

void cl_hkdf_sha3_512(const u8 *salt, size_t salt_len,
		      const u8 *ikm, size_t ikm_len,
		      const u8 *info, size_t info_len,
		      u8 *okm, size_t okm_len)
{
	u8 prk[64], zsalt[64], t[64], buf[64 + 128 + 1];
	size_t tlen = 0, pos = 0;
	u8 ctr = 1;

	memset(zsalt, 0, sizeof(zsalt));
	if (!salt || salt_len == 0) {
		salt = zsalt;
		salt_len = sizeof(zsalt);
	}
	if (info_len > 128)
		info_len = 128;

	cl_hmac_sha3_512(salt, salt_len, ikm, ikm_len, prk);
	while (pos < okm_len) {
		size_t take = okm_len - pos;

		if (tlen > 0)
			memcpy(buf, t, tlen);
		if (info_len > 0)
			memcpy(buf + tlen, info, info_len);
		buf[tlen + info_len] = ctr++;
		cl_hmac_sha3_512(prk, 64, buf, tlen + info_len + 1U, t);
		tlen = 64;
		if (take > 64)
			take = 64;
		memcpy(okm + pos, t, take);
		pos += take;
	}
	memzero_explicit(buf, sizeof(buf));
	memzero_explicit(prk, sizeof(prk));
	memzero_explicit(t, sizeof(t));
}

/* ---------------- RFC 8439 ChaCha20 + Poly1305 ---------------- */

#define CL_QR(a, b, c, d) do {			\
	(a) += (b); (d) ^= (a); (d) = cl_rotl32((d), 16); \
	(c) += (d); (b) ^= (c); (b) = cl_rotl32((b), 12); \
	(a) += (b); (d) ^= (a); (d) = cl_rotl32((d), 8);  \
	(c) += (d); (b) ^= (c); (b) = cl_rotl32((b), 7);  \
} while (0)

void cl_chacha20_block(const u8 key[32], u32 counter,
		       const u8 nonce[12], u8 out[64])
{
	u32 st[16], x[16];
	int i;

	st[0] = 0x61707865U;
	st[1] = 0x3320646eU;
	st[2] = 0x79622d32U;
	st[3] = 0x6b206574U;
	for (i = 0; i < 8; i++)
		st[4 + i] = cl_load32_le(key + (size_t)i * 4U);
	st[12] = counter;
	for (i = 0; i < 3; i++)
		st[13 + i] = cl_load32_le(nonce + (size_t)i * 4U);

	memcpy(x, st, sizeof(st));
	for (i = 0; i < 10; i++) {
		CL_QR(x[0], x[4], x[8],  x[12]);
		CL_QR(x[1], x[5], x[9],  x[13]);
		CL_QR(x[2], x[6], x[10], x[14]);
		CL_QR(x[3], x[7], x[11], x[15]);
		CL_QR(x[0], x[5], x[10], x[15]);
		CL_QR(x[1], x[6], x[11], x[12]);
		CL_QR(x[2], x[7], x[8],  x[13]);
		CL_QR(x[3], x[4], x[9],  x[14]);
	}
	for (i = 0; i < 16; i++)
		cl_store32_le(out + (size_t)i * 4U, x[i] + st[i]);

	memzero_explicit(st, sizeof(st));
	memzero_explicit(x, sizeof(x));
}

void cl_chacha20_stream_scalar(const u8 key[32], u32 counter,
			       const u8 nonce[12], u8 *out, size_t len)
{
	u8 blk[64];
	size_t off = 0;

	while (off < len) {
		size_t take = len - off;

		cl_chacha20_block(key, counter++, nonce, blk);
		if (take > 64)
			take = 64;
		memcpy(out + off, blk, take);
		off += take;
	}
	memzero_explicit(blk, sizeof(blk));
}

void cl_chacha20_stream(const u8 key[32], u32 counter,
			const u8 nonce[12], u8 *out, size_t len)
{
	size_t off = 0;

#ifdef CONFIG_SECURITY_CYCLELOCK_AVX2
	if (len >= 512U && boot_cpu_has(X86_FEATURE_AVX2) && irq_fpu_usable()) {
		kernel_fpu_begin();
		while (off + 512U <= len) {
			cl_chacha20_8blocks_avx2(key, counter, nonce, out + off);
			counter += 8U;
			off += 512U;
		}
		kernel_fpu_end();
	}
#endif
	if (off < len)
		cl_chacha20_stream_scalar(key, counter, nonce, out + off, len - off);
}

void cl_chacha20_xor_page(const u8 key[32], u32 counter,
			  const u8 nonce[12], u8 *page_buf)
{
#ifdef CONFIG_SECURITY_CYCLELOCK_AVX2
	if (boot_cpu_has(X86_FEATURE_AVX2) && irq_fpu_usable()) {
		kernel_fpu_begin();
		cl_chacha20_xor_page_avx2(key, counter, nonce, page_buf);
		kernel_fpu_end();
		return;
	}
#endif
	{
		u8 blk[64];
		size_t off, i;

		for (off = 0; off < PAGE_SIZE; off += 64U) {
			cl_chacha20_block(key, counter++, nonce, blk);
			for (i = 0; i < 64U; i++)
				page_buf[off + i] ^= blk[i];
		}
		memzero_explicit(blk, sizeof(blk));
	}
}

struct cl_poly1305_ctx {
	u32 r[5], h[5], pad[4];
	u8  buf[16];
	size_t used;
};

static void poly1305_init(struct cl_poly1305_ctx *st, const u8 key[32])
{
	int i;

	st->r[0] = (cl_load32_le(key + 0)) & 0x3ffffffU;
	st->r[1] = (cl_load32_le(key + 3) >> 2) & 0x3ffff03U;
	st->r[2] = (cl_load32_le(key + 6) >> 4) & 0x3ffc0ffU;
	st->r[3] = (cl_load32_le(key + 9) >> 6) & 0x3f03fffU;
	st->r[4] = (cl_load32_le(key + 12) >> 8) & 0x00fffffU;
	memset(st->h, 0, sizeof(st->h));
	for (i = 0; i < 4; i++)
		st->pad[i] = cl_load32_le(key + 16 + (size_t)i * 4U);
	st->used = 0;
}

static void poly1305_block(struct cl_poly1305_ctx *st, const u8 m[16], u32 hibit)
{
	u32 r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	u32 s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
	u32 h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	u64 d0, d1, d2, d3, d4;
	u32 c;

	h0 += (cl_load32_le(m + 0)) & 0x3ffffffU;
	h1 += (cl_load32_le(m + 3) >> 2) & 0x3ffffffU;
	h2 += (cl_load32_le(m + 6) >> 4) & 0x3ffffffU;
	h3 += (cl_load32_le(m + 9) >> 6) & 0x3ffffffU;
	h4 += (cl_load32_le(m + 12) >> 8) | hibit;

	d0 = (u64)h0 * r0 + (u64)h1 * s4 + (u64)h2 * s3 + (u64)h3 * s2 + (u64)h4 * s1;
	d1 = (u64)h0 * r1 + (u64)h1 * r0 + (u64)h2 * s4 + (u64)h3 * s3 + (u64)h4 * s2;
	d2 = (u64)h0 * r2 + (u64)h1 * r1 + (u64)h2 * r0 + (u64)h3 * s4 + (u64)h4 * s3;
	d3 = (u64)h0 * r3 + (u64)h1 * r2 + (u64)h2 * r1 + (u64)h3 * r0 + (u64)h4 * s4;
	d4 = (u64)h0 * r4 + (u64)h1 * r3 + (u64)h2 * r2 + (u64)h3 * r1 + (u64)h4 * r0;

	c = (u32)(d0 >> 26); h0 = (u32)d0 & 0x3ffffffU; d1 += c;
	c = (u32)(d1 >> 26); h1 = (u32)d1 & 0x3ffffffU; d2 += c;
	c = (u32)(d2 >> 26); h2 = (u32)d2 & 0x3ffffffU; d3 += c;
	c = (u32)(d3 >> 26); h3 = (u32)d3 & 0x3ffffffU; d4 += c;
	c = (u32)(d4 >> 26); h4 = (u32)d4 & 0x3ffffffU; h0 += c * 5U;
	c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(struct cl_poly1305_ctx *st, const u8 *m, size_t len)
{
	while (len > 0) {
		size_t take = 16U - st->used;

		if (take > len)
			take = len;
		memcpy(st->buf + st->used, m, take);
		st->used += take;
		m += take;
		len -= take;
		if (st->used == 16U) {
			poly1305_block(st, st->buf, 1U << 24);
			st->used = 0;
		}
	}
}

static void poly1305_final(struct cl_poly1305_ctx *st, u8 mac[16])
{
	u32 h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
	u64 f;
	size_t i;

	if (st->used > 0) {
		st->buf[st->used] = 1;
		for (i = st->used + 1U; i < 16U; i++)
			st->buf[i] = 0;
		poly1305_block(st, st->buf, 0);
	}
	h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];
	c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
	c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
	c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
	c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5U;
	c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

	g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
	g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
	g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
	g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
	g4 = h4 + c - (1U << 26);

	mask = (g4 >> 31) - 1U;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

	h0 = (h0)       | (h1 << 26);
	h1 = (h1 >> 6)  | (h2 << 20);
	h2 = (h2 >> 12) | (h3 << 14);
	h3 = (h3 >> 18) | (h4 << 8);

	f = (u64)h0 + st->pad[0];             h0 = (u32)f;
	f = (u64)h1 + st->pad[1] + (f >> 32); h1 = (u32)f;
	f = (u64)h2 + st->pad[2] + (f >> 32); h2 = (u32)f;
	f = (u64)h3 + st->pad[3] + (f >> 32); h3 = (u32)f;

	cl_store32_le(mac + 0, h0);
	cl_store32_le(mac + 4, h1);
	cl_store32_le(mac + 8, h2);
	cl_store32_le(mac + 12, h3);
	memzero_explicit(st, sizeof(*st));
}

void cl_poly1305_mac(const u8 key[32], const u8 *msg, size_t len, u8 tag[16])
{
	struct cl_poly1305_ctx p;

	poly1305_init(&p, key);
	if (len > 0)
		poly1305_update(&p, msg, len);
	poly1305_final(&p, tag);
}

/* Boot-time Known-Answer Tests: FIPS 202 SHA3-512 + RFC 8439 + AVX2 parity */
int cl_crypto_selftest(void)
{
	/* FIPS 202 SHA3-512("abc") */
	static const u8 exp_sha3_abc[64] = {
		0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a,
		0x56, 0x93, 0xcd, 0x92, 0x4b, 0x6b, 0x09, 0x6e,
		0x08, 0xf6, 0x21, 0x82, 0x74, 0x44, 0xf7, 0x0d,
		0x88, 0x4f, 0x5d, 0x02, 0x40, 0xd2, 0x71, 0x2e,
		0x10, 0xe1, 0x16, 0xe9, 0x19, 0x2a, 0xf3, 0xc9,
		0x1a, 0x7e, 0xc5, 0x76, 0x47, 0xe3, 0x93, 0x40,
		0x57, 0x34, 0x0b, 0x4c, 0xf4, 0x08, 0xd5, 0xa5,
		0x65, 0x92, 0xf8, 0x27, 0x4e, 0xec, 0x53, 0xf0
	};
	/* RFC 8439 section 2.5.2 Poly1305 vector */
	static const u8 poly_key[32] = {
		0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
		0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
		0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
		0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
	};
	static const char poly_msg[] = "Cryptographic Forum Research Group";
	static const u8 exp_poly[16] = {
		0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
		0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
	};
	u8 dig[64], tag[16], ks_s[512], ks_f[512];
	u8 key[32], nonce[12];
	int i;

	cl_sha3_512((const u8 *)"abc", 3, dig);
	if (!cl_ct_memeq(dig, exp_sha3_abc, 64))
		return -EINVAL;

	cl_poly1305_mac(poly_key, (const u8 *)poly_msg, sizeof(poly_msg) - 1, tag);
	if (!cl_ct_memeq(tag, exp_poly, 16))
		return -EINVAL;

	for (i = 0; i < 32; i++)
		key[i] = (u8)i;
	for (i = 0; i < 12; i++)
		nonce[i] = (u8)(0xa0 + i);

	cl_chacha20_stream_scalar(key, 7U, nonce, ks_s, sizeof(ks_s));
	cl_chacha20_stream(key, 7U, nonce, ks_f, sizeof(ks_f));
	if (!cl_ct_memeq(ks_s, ks_f, sizeof(ks_s)))
		return -EINVAL;

	return 0;
}
