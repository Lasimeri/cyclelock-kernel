/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _SECURITY_CYCLELOCK_INTERNAL_H
#define _SECURITY_CYCLELOCK_INTERNAL_H

#include <linux/atomic.h>
#include <linux/cyclelock.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <uapi/linux/cyclelock.h>

#define CL_API_VERSION        1U
#define CL_RING_BYTES         4096U
#define CL_DEFAULT_WINDOW     64U
#define CL_HOT_RING_SLOTS     128U

/* Crypto primitives (cl_crypto.c + cl_chacha20_avx2.c) -- zero AES-256 */
struct cl_sha3_ctx {
	u64 st[25];
	size_t used;
};

void cl_sha3_512_init(struct cl_sha3_ctx *ctx);
void cl_sha3_512_update(struct cl_sha3_ctx *ctx, const u8 *data, size_t len);
void cl_sha3_512_final(struct cl_sha3_ctx *ctx, u8 out[64]);
void cl_sha3_512(const u8 *data, size_t len, u8 out[64]);

void cl_hmac_sha3_512(const u8 *key, size_t key_len,
		      const u8 *msg, size_t msg_len, u8 out[64]);
void cl_hkdf_sha3_512(const u8 *salt, size_t salt_len,
		      const u8 *ikm, size_t ikm_len,
		      const u8 *info, size_t info_len,
		      u8 *okm, size_t okm_len);

void cl_chacha20_block(const u8 key[32], u32 counter,
		       const u8 nonce[12], u8 out[64]);
void cl_chacha20_stream_scalar(const u8 key[32], u32 counter,
			       const u8 nonce[12], u8 *out, size_t len);
void cl_chacha20_stream(const u8 key[32], u32 counter,
			const u8 nonce[12], u8 *out, size_t len);
void cl_chacha20_xor_page(const u8 key[32], u32 counter,
			  const u8 nonce[12], u8 *page_buf);
void cl_poly1305_mac(const u8 key[32], const u8 *msg, size_t len, u8 tag[16]);
bool cl_ct_memeq(const u8 *a, const u8 *b, size_t len);
int  cl_crypto_selftest(void);

#ifdef CONFIG_SECURITY_CYCLELOCK_AVX2
void cl_chacha20_8blocks_avx2(const u8 key[32], u32 counter,
			      const u8 nonce[12], u8 out[512]);
void cl_chacha20_xor_page_avx2(const u8 key[32], u32 counter,
			       const u8 nonce[12], u8 page_buf[4096]);
#endif

/* Extended Binary Golay [24, 12, 8] fuzzy extractor (cl_golay.c) */
void cl_golay24_init(void);
u32  cl_golay24_encode(u16 data12);
int  cl_golay24_decode_lut(u32 rx24, u16 *out12);
int  cl_golay24_selftest(void);

/* Active silicon RNG & ARAKM v2 plane (cl_silicon.c) */
struct cl_silicon_state {
	spinlock_t lock;
	u8  ratchet_state[64];
	u8  hw_binding_key[64];
	u32 helper_P[3];
	u64 epoch;
	u64 rdrand_tsc_p50;
	u64 rdseed_tsc_p50;
	u64 crng_feeds;
	u32 rct_max;
	u32 apt_max;
	u32 stuck_cnt;
	u32 sp800_90b_ok;
	u32 golay_ok;
	u32 kat_ok;
	u32 avx2_active;
	u32 hw_sme_active;
	u32 rdpru_active;
};

extern struct cl_silicon_state cl_silicon;

u64  cl_rdtscp_fenced(void);
int  cl_silicon_init(void);
int  cl_silicon_harvest_burst(u8 out64[64], u64 *tsc_out);
int  cl_silicon_ratchet_global(void);
void cl_silicon_derive_proc_genesis(u64 pid_tag, u8 out64[64]);
void cl_silicon_start_reseed_worker(void);

/* Per-CPU lockless CycleLock execution engine (cl_exec.c) */
void cl_exec_init_all_cpus(void);
void cl_exec_rekey_all_cpus(void);
void cl_exec_get_totals(u64 *syscalls, u64 *scheds, u64 *kstack_draws);
int  cl_exec_alu_selfcheck(struct cyclelock_alu_check_resp *resp);

/* Per-mm real-time SOFTLEAF_CYCLELOCK RAM encryption engine (cl_mm.c) */
struct cl_page_meta {
	u64 epoch;
	u64 gen_ctr;
	u64 vaddr;
	u8  tag[16];
};

struct cl_mm_ctx {
	struct mm_struct *mm;
	struct mutex crypt_lock;
	spinlock_t hot_lock;
	u8  ratchet_state[64];
	u8  epoch_key[32];
	u8  mac_key[32];
	u8  epoch_nonce[12];
	u64 epoch;
	u32 flags;
	u32 window_pages;
	unsigned long last_seal_jiffies;
	atomic_t seal_queued;
	atomic64_t page_gen_ctr;
	atomic64_t sealed_pages;
	atomic64_t total_encrypts;
	atomic64_t total_decrypts;
	struct xarray page_tags;
	unsigned long hot_ring[CL_HOT_RING_SLOTS];
	u32 hot_head;
	struct work_struct seal_work;
};

extern struct workqueue_struct *cl_seal_wq;
extern atomic64_t cl_stat_pages_sealed;
extern atomic64_t cl_stat_code_pages_sealed;
extern atomic64_t cl_stat_pages_decrypted;
extern atomic64_t cl_stat_tamper_kills;
extern atomic64_t cl_stat_active_mms;

int  cl_mm_subsystem_init(void);
struct cl_mm_ctx *cl_mm_ensure_ctx(struct mm_struct *mm, u32 flags, u32 window_pages);
void cl_mm_queue_seal(struct mm_struct *mm);
bool cl_mm_try_stash_seal(struct mm_struct *mm);
void cl_mm_dispatch_stashed_seal(struct mm_struct *mm);
int  cl_mm_seal_range(struct mm_struct *mm, unsigned long start, unsigned long len,
		      u64 *sealed_out, u64 *skipped_out);
int  cl_mm_rotate_epoch(struct mm_struct *mm, struct cyclelock_rotate_resp *resp);
int  cl_mm_audit_page(struct mm_struct *mm, struct cyclelock_audit_page_req *req);
int  cl_mm_inject_bitflip(struct mm_struct *mm, struct cyclelock_bitflip_req *req);

/* Boot parameters and LSM policy (cl_lsm.c) */
extern int cl_param_mode;
extern int cl_param_lockdown;
extern int cl_param_reseed_ms;
extern int cl_param_window_pages;

#endif /* _SECURITY_CYCLELOCK_INTERNAL_H */
