// SPDX-License-Identifier: GPL-2.0-only
/*
 * Extended Binary Golay [24, 12, 8] Self-Dual Symmetric Fuzzy Extractor Codec
 * Exact kernel port of cyclelock-rng/src/golay24.c with 16 KiB L1 LUT.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include "cl_internal.h"

static const u16 CL_GOLAY_B[12] = {
	0x0dc5U, 0x0ee2U, 0x0b71U, 0x0db8U, 0x0adcU, 0x096eU,
	0x08b7U, 0x0c5bU, 0x0e2dU, 0x0f16U, 0x0b8bU, 0x07ffU
};

static u32 cl_golay_syn_lut[4096];
static bool cl_golay_ready;

u32 cl_golay24_encode(u16 data12)
{
	u32 p = 0;
	int i;

	for (i = 0; i < 12; i++) {
		u32 mask = (u32)(-((data12 >> i) & 1U));
		p ^= (u32)CL_GOLAY_B[i] & mask;
	}
	return ((u32)(data12 & 0xFFFU) << 12) | (p & 0xFFFU);
}

static u16 cl_golay24_syndrome(u32 cw24)
{
	u16 d = (u16)((cw24 >> 12) & 0xFFFU);
	u16 p = (u16)(cw24 & 0xFFFU);

	return (u16)(p ^ (cl_golay24_encode(d) & 0xFFFU));
}

void cl_golay24_init(void)
{
	int i, j, k;

	if (cl_golay_ready)
		return;

	memset(cl_golay_syn_lut, 0, sizeof(cl_golay_syn_lut));
	cl_golay_syn_lut[0] = 0x80000000U;

	for (i = 0; i < 24; i++) {
		u32 e = 1U << i;
		cl_golay_syn_lut[cl_golay24_syndrome(e)] = 0x80000000U | e;
	}
	for (i = 0; i < 24; i++) {
		for (j = i + 1; j < 24; j++) {
			u32 e = (1U << i) | (1U << j);
			cl_golay_syn_lut[cl_golay24_syndrome(e)] = 0x80000000U | e;
		}
	}
	for (i = 0; i < 24; i++) {
		for (j = i + 1; j < 24; j++) {
			for (k = j + 1; k < 24; k++) {
				u32 e = (1U << i) | (1U << j) | (1U << k);
				cl_golay_syn_lut[cl_golay24_syndrome(e)] = 0x80000000U | e;
			}
		}
	}
	cl_golay_ready = true;
}

int cl_golay24_decode_lut(u32 rx24, u16 *out12)
{
	u16 s;
	u32 entry, corrected;

	if (unlikely(!cl_golay_ready))
		cl_golay24_init();

	s = cl_golay24_syndrome(rx24);
	entry = cl_golay_syn_lut[s];
	corrected = rx24 ^ (entry & 0xFFFFFFU);
	*out12 = (u16)((corrected >> 12) & 0xFFFU);
	return (int)(entry >> 31);
}

int cl_golay24_selftest(void)
{
	u16 msg = 0x0a53U, out = 0;
	u32 cw;
	int i, j;

	cl_golay24_init();
	cw = cl_golay24_encode(msg);

	/* Verify exact decode across all weight-1 and sample weight-2/3 errors */
	for (i = 0; i < 24; i++) {
		if (!cl_golay24_decode_lut(cw ^ (1U << i), &out) || out != msg)
			return -EINVAL;
	}
	for (i = 0; i < 12; i++) {
		j = (i + 7) % 24;
		if (!cl_golay24_decode_lut(cw ^ (1U << i) ^ (1U << j) ^ (1U << ((j + 5) % 24)), &out) ||
		    out != msg)
			return -EINVAL;
	}
	/* Weight-4 uncorrectable error must fail closed */
	if (cl_golay24_decode_lut(cw ^ 0x00000FU, &out))
		return -EINVAL;

	return 0;
}
