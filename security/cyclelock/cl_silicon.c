// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock Active-Silicon RNG Plane (ARAKM v2 In-Kernel)
 * Plane 1: RDRAND + RDSEED + RDTSCP + RDPRU(APERF) + NIST SP 800-90B RCT/APT gate
 * Plane 2: Isometric 8-bit thermometer coding + 3x Extended Binary Golay [24,12,8]
 * Plane 3: Continuous 512-bit SHA3-512 ratchet feeding Linux CRNG + CycleLock CPUs
 */
#include <linux/cc_platform.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <asm/cpufeature.h>
#include <asm/msr.h>
#include "cl_internal.h"

struct cl_silicon_state cl_silicon;
static struct delayed_work cl_ratchet_dwork;

u64 cl_rdtscp_fenced(void)
{
	u32 lo, hi, aux;

	asm volatile(
		"lfence\n\t"
		"rdtscp\n\t"
		"lfence\n\t"
		: "=a"(lo), "=d"(hi), "=c"(aux)
		:
		: "memory");
	return ((u64)hi << 32) | (u64)lo;
}

static u64 cl_rdpru_aperf(void)
{
	if (boot_cpu_has(X86_FEATURE_RDPRU)) {
		u32 lo, hi;

		asm volatile(
			"lfence\n\t"
			".byte 0x0f, 0x01, 0xfd\n\t" /* rdpru */
			"lfence\n\t"
			: "=a"(lo), "=d"(hi)
			: "c"(1U)
			: "memory");
		return ((u64)hi << 32) | (u64)lo;
	}
	return cl_rdtscp_fenced();
}

static bool cl_hw_rdrand64(u64 *val)
{
	u64 r = 0;
	u8 ok = 0;
	int i;

	if (!boot_cpu_has(X86_FEATURE_RDRAND))
		return false;

	for (i = 0; i < 64; i++) {
		asm volatile(
			".byte 0x48, 0x0f, 0xc7, 0xf0\n\t" /* rdrand %rax */
			"setc %1\n\t"
			: "=a"(r), "=q"(ok)
			:
			: "cc");
		if (ok) {
			*val = r;
			return true;
		}
	}
	return false;
}

static bool cl_hw_rdseed64(u64 *val)
{
	u64 r = 0;
	u8 ok = 0;
	int i;

	if (!boot_cpu_has(X86_FEATURE_RDSEED))
		return false;

	for (i = 0; i < 256; i++) {
		asm volatile(
			".byte 0x48, 0x0f, 0xc7, 0xf8\n\t" /* rdseed %rax */
			"setc %1\n\t"
			: "=a"(r), "=q"(ok)
			:
			: "cc");
		if (ok) {
			*val = r;
			return true;
		}
	}
	return false;
}

static bool cl_sp800_90b_check(const u8 *buf, size_t len,
			       u32 *rct_out, u32 *apt_out, u32 *stuck_out)
{
	u32 run = 1, max_run = 1, apt_max = 0, stuck = 0;
	size_t i, off, j;

	for (i = 1; i < len; i++) {
		if (buf[i] == buf[i - 1]) {
			if (++run > max_run)
				max_run = run;
		} else {
			run = 1;
		}
	}
	for (off = 0; off + 512U <= len; off += 512U) {
		u8 tgt = buf[off];
		u32 c = 1;

		for (j = 1; j < 512U; j++) {
			if (buf[off + j] == tgt)
				c++;
		}
		if (c > apt_max)
			apt_max = c;
	}
	for (off = 0; off + 8U <= len; off += 8U) {
		u64 w;

		memcpy(&w, buf + off, 8);
		if (w == 0ULL || w == ~0ULL)
			stuck++;
	}
	*rct_out = max_run;
	*apt_out = apt_max;
	*stuck_out = stuck;
	return max_run < 8U && apt_max < 16U && stuck == 0U;
}

static u32 cl_clamp_thermo8(u64 val, u64 lo, u64 step)
{
	u32 q = 0;

	if (val > lo) {
		u64 d = (val - lo) / (step ? step : 1ULL);
		q = (d > 8U) ? 8U : (u32)d;
	}
	return (q == 0U) ? 0U : ((1U << q) - 1U);
}

static int cl_cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a;
	u64 y = *(const u64 *)b;

	return (x > y) - (x < y);
}

int cl_silicon_harvest_burst(u8 out64[64], u64 *tsc_out)
{
	u64 words[8];
	u8 os_buf[32];
	u64 t0, t1, a0, a1;
	struct cl_sha3_ctx h;
	int i;

	t0 = cl_rdtscp_fenced();
	a0 = cl_rdpru_aperf();
	for (i = 0; i < 4; i++) {
		if (!cl_hw_rdrand64(&words[i]))
			get_random_bytes(&words[i], sizeof(words[i]));
	}
	for (i = 4; i < 6; i++) {
		if (!cl_hw_rdseed64(&words[i])) {
			if (!cl_hw_rdrand64(&words[i]))
				get_random_bytes(&words[i], sizeof(words[i]));
		}
	}
	get_random_bytes(os_buf, sizeof(os_buf));
	a1 = cl_rdpru_aperf();
	t1 = cl_rdtscp_fenced();
	words[6] = t1 - t0;
	words[7] = a1 - a0;

	/* Fail-closed against stuck all-zero or all-one hardware words */
	for (i = 0; i < 6; i++) {
		if (words[i] == 0ULL || words[i] == ~0ULL) {
			memzero_explicit(words, sizeof(words));
			memzero_explicit(os_buf, sizeof(os_buf));
			return -EIO;
		}
	}

	cl_sha3_512_init(&h);
	cl_sha3_512_update(&h, (const u8 *)"CYCLELOCK-KERNEL-v1-BURST", 25);
	cl_sha3_512_update(&h, (const u8 *)words, sizeof(words));
	cl_sha3_512_update(&h, os_buf, sizeof(os_buf));
	cl_sha3_512_final(&h, out64);

	if (tsc_out)
		*tsc_out = t1;
	memzero_explicit(words, sizeof(words));
	memzero_explicit(os_buf, sizeof(os_buf));
	return 0;
}

int cl_silicon_ratchet_global(void)
{
	u8 burst[64], ikm[128], ep_salt[8], next_state[64];
	unsigned long flags;
	u64 new_ep;
	int ret;

	ret = cl_silicon_harvest_burst(burst, NULL);
	if (ret)
		return ret;

	/* Feed SHA3-512 conditioned active silicon entropy into Linux CRNG */
	add_device_randomness(burst, sizeof(burst));

	spin_lock_irqsave(&cl_silicon.lock, flags);
	new_ep = ++cl_silicon.epoch;
	cl_silicon.crng_feeds++;
	memcpy(ikm, cl_silicon.ratchet_state, 64);
	memcpy(ikm + 64, burst, 64);
	ep_salt[0] = (u8)new_ep;
	ep_salt[1] = (u8)(new_ep >> 8);
	ep_salt[2] = (u8)(new_ep >> 16);
	ep_salt[3] = (u8)(new_ep >> 24);
	ep_salt[4] = (u8)(new_ep >> 32);
	ep_salt[5] = (u8)(new_ep >> 40);
	ep_salt[6] = (u8)(new_ep >> 48);
	ep_salt[7] = (u8)(new_ep >> 56);
	cl_hkdf_sha3_512(ep_salt, sizeof(ep_salt), ikm, sizeof(ikm),
			 (const u8 *)"ARAKM-KERNEL-RATCHET", 20,
			 next_state, sizeof(next_state));
	memcpy(cl_silicon.ratchet_state, next_state, 64);
	spin_unlock_irqrestore(&cl_silicon.lock, flags);

	cl_exec_rekey_all_cpus();

	memzero_explicit(burst, sizeof(burst));
	memzero_explicit(ikm, sizeof(ikm));
	memzero_explicit(next_state, sizeof(next_state));
	return 0;
}

void cl_silicon_derive_proc_genesis(u64 pid_tag, u8 out64[64])
{
	u8 ikm[128], salt[16], burst[64];
	unsigned long flags;
	u64 tsc = cl_rdtscp_fenced();

	if (cl_silicon_harvest_burst(burst, &tsc) != 0)
		get_random_bytes(burst, sizeof(burst));

	spin_lock_irqsave(&cl_silicon.lock, flags);
	memcpy(ikm, cl_silicon.ratchet_state, 64);
	spin_unlock_irqrestore(&cl_silicon.lock, flags);
	memcpy(ikm + 64, burst, 64);

	memcpy(salt, &pid_tag, 8);
	memcpy(salt + 8, &tsc, 8);
	cl_hkdf_sha3_512(salt, sizeof(salt), ikm, sizeof(ikm),
			 (const u8 *)"CYCLELOCK-PROC-GENESIS", 22, out64, 64);

	memzero_explicit(ikm, sizeof(ikm));
	memzero_explicit(burst, sizeof(burst));
}

static void cl_ratchet_worker_fn(struct work_struct *work)
{
	int delay_ms = cl_param_reseed_ms;

	cl_silicon_ratchet_global();
	if (delay_ms < 250)
		delay_ms = 250;
	schedule_delayed_work(&cl_ratchet_dwork, msecs_to_jiffies(delay_ms));
}

void cl_silicon_start_reseed_worker(void)
{
	int delay_ms = cl_param_reseed_ms;

	if (delay_ms < 250)
		delay_ms = 250;
	INIT_DELAYED_WORK(&cl_ratchet_dwork, cl_ratchet_worker_fn);
	schedule_delayed_work(&cl_ratchet_dwork, msecs_to_jiffies(delay_ms));
}

int cl_silicon_init(void)
{
	enum { NS = 128 };
	struct cl_boot_probe_buf {
		u64 t_rr[NS];
		u64 t_rs[NS];
		u64 a_rr[NS];
		u8  raw_stream[1024];
	} *pb;
	u32 rct1, apt1, stk1, rct2, apt2, stk2;
	u32 t0_v, t1_v, t2_v, fblk[3];
	u8 gen[112], r_bytes[6];
	u64 ratio_x100;
	int i;

	spin_lock_init(&cl_silicon.lock);
	cl_golay24_init();

	cl_silicon.kat_ok = (cl_crypto_selftest() == 0) ? 1U : 0U;
	cl_silicon.golay_ok = (cl_golay24_selftest() == 0) ? 1U : 0U;
#ifdef CONFIG_SECURITY_CYCLELOCK_AVX2
	cl_silicon.avx2_active = boot_cpu_has(X86_FEATURE_AVX2) ? 1U : 0U;
#else
	cl_silicon.avx2_active = 0U;
#endif
	cl_silicon.hw_sme_active = cc_platform_has(CC_ATTR_HOST_MEM_ENCRYPT) ? 1U : 0U;
	cl_silicon.rdpru_active = boot_cpu_has(X86_FEATURE_RDPRU) ? 1U : 0U;

	pb = kzalloc(sizeof(*pb), GFP_KERNEL);
	if (!pb)
		return -ENOMEM;

	for (i = 0; i < NS; i++) {
		u64 v1 = 0, v2 = 0, t0, t1, a0, a1;

		t0 = cl_rdtscp_fenced();
		if (!cl_hw_rdrand64(&v1))
			get_random_bytes(&v1, sizeof(v1));
		t1 = cl_rdtscp_fenced();
		pb->t_rr[i] = t1 - t0;

		a0 = cl_rdpru_aperf();
		if (!cl_hw_rdrand64(&v2))
			get_random_bytes(&v2, sizeof(v2));
		a1 = cl_rdpru_aperf();
		pb->a_rr[i] = a1 - a0;

		t0 = cl_rdtscp_fenced();
		if (!cl_hw_rdseed64(&v2)) {
			if (!cl_hw_rdrand64(&v2))
				get_random_bytes(&v2, sizeof(v2));
		}
		t1 = cl_rdtscp_fenced();
		pb->t_rs[i] = t1 - t0;

		if (i < 64) {
			memcpy(pb->raw_stream + (size_t)i * 8U, &v1, 8);
			memcpy(pb->raw_stream + 512U + (size_t)i * 8U, &v2, 8);
		}
	}

	cl_silicon.sp800_90b_ok =
		(cl_sp800_90b_check(pb->raw_stream, 512, &rct1, &apt1, &stk1) &&
		 cl_sp800_90b_check(pb->raw_stream + 512, 512, &rct2, &apt2, &stk2)) ? 1U : 0U;
	cl_silicon.rct_max = max(rct1, rct2);
	cl_silicon.apt_max = max(apt1, apt2);
	cl_silicon.stuck_cnt = stk1 + stk2;

	sort(pb->t_rr, NS, sizeof(u64), cl_cmp_u64, NULL);
	sort(pb->t_rs, NS, sizeof(u64), cl_cmp_u64, NULL);
	sort(pb->a_rr, NS, sizeof(u64), cl_cmp_u64, NULL);

	cl_silicon.rdrand_tsc_p50 = pb->t_rr[NS / 2];
	cl_silicon.rdseed_tsc_p50 = pb->t_rs[NS / 2];

	ratio_x100 = (cl_silicon.rdseed_tsc_p50 * 100ULL) /
		     (cl_silicon.rdrand_tsc_p50 ? cl_silicon.rdrand_tsc_p50 : 1ULL);
	t0_v = cl_clamp_thermo8(ratio_x100, 200, 250);
	t1_v = cl_clamp_thermo8(cl_silicon.rdrand_tsc_p50, 0, 76);
	t2_v = cl_clamp_thermo8(cl_silicon.rdseed_tsc_p50, 1180, 500);

	fblk[0] = ((t0_v << 16) | (t1_v << 8) | t2_v) & 0xFFFFFFU;
	fblk[1] = ((t1_v << 16) | (t2_v << 8) | t0_v) & 0xFFFFFFU;
	fblk[2] = ((t2_v << 16) | (t0_v << 8) | t1_v) & 0xFFFFFFU;

	cl_sha3_512(pb->raw_stream, sizeof(pb->raw_stream), cl_silicon.ratchet_state);
	cl_hkdf_sha3_512(cl_silicon.ratchet_state, 64, pb->raw_stream, sizeof(pb->raw_stream),
			 (const u8 *)"ARAKM-KERNEL-GENESIS", 20, gen, sizeof(gen));

	for (i = 0; i < 3; i++) {
		u16 r12 = (u16)((gen[i * 2] | ((u16)gen[i * 2 + 1] << 8)) & 0xFFFU);
		u32 cw = cl_golay24_encode(r12);

		cl_silicon.helper_P[i] = (fblk[i] ^ cw) & 0xFFFFFFU;
		r_bytes[i * 2] = (u8)(r12 & 0xFFU);
		r_bytes[i * 2 + 1] = (u8)(r12 >> 8);
	}

	cl_hkdf_sha3_512(gen + 6, 16, r_bytes, sizeof(r_bytes),
			 (const u8 *)"ARAKM-KERNEL-HWBIND", 19,
			 cl_silicon.hw_binding_key, 64);

	/* Fold hardware binding + genesis entropy into epoch 1 ratchet and kernel CRNG */
	cl_hkdf_sha3_512(cl_silicon.hw_binding_key, 64, gen, sizeof(gen),
			 (const u8 *)"ARAKM-KERNEL-EPOCH1", 19,
			 cl_silicon.ratchet_state, 64);
	cl_silicon.epoch = 1ULL;
	cl_silicon.crng_feeds = 1ULL;
	add_device_randomness(cl_silicon.ratchet_state, 64);

	memzero_explicit(pb, sizeof(*pb));
	kfree(pb);
	memzero_explicit(gen, sizeof(gen));
	memzero_explicit(r_bytes, sizeof(r_bytes));
	return (cl_silicon.kat_ok && cl_silicon.golay_ok) ? 0 : -EINVAL;
}
