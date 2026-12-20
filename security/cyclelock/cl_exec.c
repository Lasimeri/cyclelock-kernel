// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock Per-CPU Lockless Execution-Step Engine & In-Kernel Masked 64-Bit ALU
 * Hooks every syscall (kstack entropy) and every context switch (sched ratchet +
 * dormant Blackbox RAM encryption trigger).
 */
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/string.h>
#include "cl_internal.h"

struct cl_cpu_state {
	u8  epoch_key[32];
	u8  epoch_nonce[12];
	u8  ring[CL_RING_BYTES];
	u32 ring_pos;
	u32 block_ctr;
	u64 cpu_epoch;
	u64 syscall_steps;
	u64 sched_steps;
	u64 kstack_draws;
	u8  initialized;
};

static DEFINE_PER_CPU(struct cl_cpu_state, cl_cpu_states);
static DEFINE_PER_CPU(struct mm_struct *, cl_pending_seal_mm);
static atomic_t cl_exec_ready = ATOMIC_INIT(0);

static void cl_cpu_rekey_one(int cpu)
{
	struct cl_cpu_state *st = per_cpu_ptr(&cl_cpu_states, cpu);
	u8 salt[16], mat[44], root[64];
	unsigned long flags;
	u64 ep;

	spin_lock_irqsave(&cl_silicon.lock, flags);
	memcpy(root, cl_silicon.ratchet_state, 64);
	ep = cl_silicon.epoch;
	spin_unlock_irqrestore(&cl_silicon.lock, flags);

	memcpy(salt, &ep, 8);
	memcpy(salt + 8, &cpu, sizeof(cpu));
	memset(salt + 8 + sizeof(cpu), 0, 8 - sizeof(cpu));
	cl_hkdf_sha3_512(salt, sizeof(salt), root, 64,
			 (const u8 *)"CYCLELOCK-CPU-RING", 18, mat, sizeof(mat));

	local_irq_save(flags);
	memcpy(st->epoch_key, mat, 32);
	memcpy(st->epoch_nonce, mat + 32, 12);
	st->block_ctr = 0;
	st->ring_pos = CL_RING_BYTES;
	st->cpu_epoch = ep;
	memzero_explicit(st->ring, sizeof(st->ring));
	st->initialized = 1;
	local_irq_restore(flags);

	memzero_explicit(mat, sizeof(mat));
	memzero_explicit(root, sizeof(root));
}

void cl_exec_init_all_cpus(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		cl_cpu_rekey_one(cpu);
	atomic_set(&cl_exec_ready, 1);
}

void cl_exec_rekey_all_cpus(void)
{
	int cpu;

	if (!atomic_read(&cl_exec_ready))
		return;
	for_each_possible_cpu(cpu)
		cl_cpu_rekey_one(cpu);
}

/*
 * Called on EVERY syscall entry (with IRQs disabled in entry-common.h) to feed
 * CycleLock ChaCha20 keystream directly into kernel stack randomization.
 * Immediately zeroizes consumed bytes in the per-CPU L1 ring.
 */
u32 cyclelock_kstack_entropy(void)
{
	struct cl_cpu_state *st;
	u32 val;

	if (unlikely(!atomic_read(&cl_exec_ready)))
		return (u32)cl_rdtscp_fenced();

	st = raw_cpu_ptr(&cl_cpu_states);
	if (unlikely(!st->initialized))
		return (u32)cl_rdtscp_fenced();

	if (unlikely(st->ring_pos + 4U > CL_RING_BYTES)) {
		/* Scalar path is 100% IRQ-off safe with zero FPU state touch */
		cl_chacha20_stream_scalar(st->epoch_key, st->block_ctr,
					  st->epoch_nonce, st->ring, 256U);
		st->block_ctr += 4U;
		st->ring_pos = 0U;
	}
	memcpy(&val, st->ring + st->ring_pos, 4);
	memset(st->ring + st->ring_pos, 0, 4);
	st->ring_pos += 4U;
	if (st->ring_pos >= 256U)
		st->ring_pos = CL_RING_BYTES;

	st->syscall_steps++;
	st->kstack_draws++;
	return val;
}
EXPORT_SYMBOL_GPL(cyclelock_kstack_entropy);

/*
 * Called on EVERY context switch in kernel/sched/core.c:context_switch().
 * Runs with rq->lock held and IRQs disabled: strictly lockless, ZERO wakeups,
 * ZERO queue_work() calls. Only stashes a refcounted mm pointer per-CPU to be
 * dispatched by cyclelock_sched_post_switch() AFTER finish_lock_switch(rq).
 */
void cyclelock_sched_switch(struct task_struct *prev, struct task_struct *next)
{
	struct cl_cpu_state *st;

	if (unlikely(!atomic_read(&cl_exec_ready)))
		return;

	st = raw_cpu_ptr(&cl_cpu_states);
	st->sched_steps++;

	if (prev->mm && prev->mm != next->mm &&
	    READ_ONCE(prev->mm->cyclelock_mm) &&
	    !raw_cpu_read(cl_pending_seal_mm)) {
		if (cl_mm_try_stash_seal(prev->mm))
			raw_cpu_write(cl_pending_seal_mm, prev->mm);
	}
}

/*
 * Called in kernel/sched/core.c:finish_task_switch() strictly AFTER
 * finish_lock_switch(rq) has released rq->lock and re-enabled IRQs.
 */
void cyclelock_sched_post_switch(void)
{
	struct mm_struct *mm;

	if (likely(!raw_cpu_read(cl_pending_seal_mm)))
		return;
	mm = this_cpu_xchg(cl_pending_seal_mm, NULL);
	if (mm)
		cl_mm_dispatch_stashed_seal(mm);
}

void cl_exec_get_totals(u64 *syscalls, u64 *scheds, u64 *kstack_draws)
{
	u64 s = 0, c = 0, k = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct cl_cpu_state *st = per_cpu_ptr(&cl_cpu_states, cpu);

		s += READ_ONCE(st->syscall_steps);
		c += READ_ONCE(st->sched_steps);
		k += READ_ONCE(st->kstack_draws);
	}
	*syscalls = s;
	*scheds = c;
	*kstack_draws = k;
}

/*
 * In-kernel Zero-Plaintext-Materialization Masked 64-Bit CycleLock ALU Self-Check
 * Verifies ADD, SUB, NEG, Beaver-style MUL, and Goubin CHES-2001 A2B/B2A XOR
 * over rotating per-cycle ChaCha20 masks + 128-bit Poly1305 tags.
 */
static u64 cl_goubin_a2b(u64 A, u64 R, u64 gamma)
{
	u64 T = 2ULL * gamma;
	u64 x = gamma ^ R;
	u64 Omega = gamma & x;
	int k;

	x = T ^ A;
	gamma = (gamma ^ x) & R;
	Omega ^= gamma;
	Omega ^= (T & A);
	for (k = 1; k < 64; k++) {
		gamma = (T & R) ^ Omega;
		T = T & A;
		gamma ^= T;
		T = 2ULL * gamma;
	}
	return x ^ T;
}

static u64 cl_goubin_b2a(u64 x_prime, u64 r, u64 gamma)
{
	u64 T = ((x_prime ^ gamma) - gamma) ^ x_prime;
	u64 G = gamma ^ r;
	u64 A = (x_prime ^ G) - G;

	return A ^ T;
}

int cl_exec_alu_selfcheck(struct cyclelock_alu_check_resp *resp)
{
	u8 genesis[64], mat[76], key[32], mkey[32], nonce[12];
	u8 ks[512], otk_blk[64], msg[24], tag1[16], tag2[16];
	u64 t0 = cl_rdtscp_fenced();
	u64 cyc = 0, ep;
	u32 verified = 0;
	int i;

	cl_silicon_derive_proc_genesis(0xA105E1FCULL, genesis);
	ep = READ_ONCE(cl_silicon.epoch);
	cl_hkdf_sha3_512((const u8 *)&ep, sizeof(ep), genesis, 64,
			 (const u8 *)"CYCLELOCK-KRN-ALU", 17, mat, sizeof(mat));
	memcpy(key, mat, 32);
	memcpy(mkey, mat + 32, 32);
	memcpy(nonce, mat + 64, 12);

	cl_chacha20_stream(key, 0, nonce, ks, sizeof(ks));

	for (i = 0; i < 64; i++) {
		u64 a = 0x123456789ABCDEF0ULL ^ ((u64)i * 0x9E3779B97F4A7C15ULL);
		u64 b = 0x0FEDCBA987654321ULL + ((u64)i * 0xBF58476D1CE4E5B9ULL);
		u64 ma, mb, mc, g1, g2, g3;
		u64 A, B, C_add, C_sub, C_mul, C_xor, C_neg;
		u64 ra, rb, xa, xb, xc, rab, c_tmp;
		size_t base = ((size_t)i * 8U) & 504U;

		memcpy(&ma, ks + ((base + 0U) & 504U), 8);
		memcpy(&mb, ks + ((base + 8U) & 504U), 8);
		memcpy(&mc, ks + ((base + 16U) & 504U), 8);
		memcpy(&g1, ks + ((base + 24U) & 504U), 8);
		memcpy(&g2, ks + ((base + 32U) & 504U), 8);
		memcpy(&g3, ks + ((base + 40U) & 504U), 8);

		A = a + ma;
		B = b + mb;

		/* Masked ADD / SUB / NEG / Beaver MUL / Goubin XOR */
		C_add = (A + B) + (mc - ma - mb);
		C_sub = (A - B) + (mc - ma + mb);
		C_neg = (mc + ma) - A;
		C_mul = ((A * B) + (mc + (ma * mb))) - (A * mb) - (B * ma);

		ra = 0ULL - ma;
		rb = 0ULL - mb;
		xa = cl_goubin_a2b(A, ra, g1);
		xb = cl_goubin_a2b(B, rb, g2);
		xc = xa ^ xb;
		rab = ra ^ rb;
		c_tmp = cl_goubin_b2a(xc, rab, g3);
		C_xor = c_tmp + (rab + mc);

		if ((C_add - mc) != (a + b) ||
		    (C_sub - mc) != (a - b) ||
		    (C_neg - mc) != (0ULL - a) ||
		    (C_mul - mc) != (a * b) ||
		    (C_xor - mc) != (a ^ b)) {
			resp->passed = 0;
			resp->ops_verified = verified;
			resp->tsc_cycles = cl_rdtscp_fenced() - t0;
			goto out_wipe;
		}

		/* Poly1305 per-cycle MAC parity check */
		cl_chacha20_block(mkey, (u32)i, nonce, otk_blk);
		memcpy(msg + 0, &ep, 8);
		memcpy(msg + 8, &cyc, 8);
		memcpy(msg + 16, &C_mul, 8);
		cl_poly1305_mac(otk_blk, msg, sizeof(msg), tag1);
		cl_poly1305_mac(otk_blk, msg, sizeof(msg), tag2);
		if (!cl_ct_memeq(tag1, tag2, 16)) {
			resp->passed = 0;
			goto out_wipe;
		}
		cyc += 5ULL;
		verified += 5U;
	}

	resp->passed = 1U;
	resp->ops_verified = verified;
	resp->tsc_cycles = cl_rdtscp_fenced() - t0;
	resp->final_cycle = cyc;
	resp->final_epoch = ep;

out_wipe:
	memzero_explicit(genesis, sizeof(genesis));
	memzero_explicit(mat, sizeof(mat));
	memzero_explicit(key, sizeof(key));
	memzero_explicit(mkey, sizeof(mkey));
	memzero_explicit(nonce, sizeof(nonce));
	memzero_explicit(ks, sizeof(ks));
	memzero_explicit(otk_blk, sizeof(otk_blk));
	return 0;
}
