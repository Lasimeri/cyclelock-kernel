/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_CYCLELOCK_H
#define _UAPI_LINUX_CYCLELOCK_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define CYCLELOCK_DEV_PATH "/dev/cyclelock"
#define CYCLELOCK_IOC_MAGIC 'C'

/* Process Blackbox enrollment flags */
#define CL_FLAG_ACTIVE            (1U << 0)
#define CL_FLAG_SEAL_ON_SCHED     (1U << 1)
#define CL_FLAG_STRICT_NO_PTRACE  (1U << 2)
#define CL_FLAG_NO_COREDUMP       (1U << 3)
#define CL_FLAG_INHERIT_CHILDREN  (1U << 4)
#define CL_FLAG_ENCRYPT_CODE      (1U << 5)
#define CL_FLAG_TAMPERED          (1U << 31)

struct cyclelock_enroll_req {
	__u32 flags;
	__u32 window_pages; /* Max hot plaintext pages retained before sealing (0 = default) */
	__u64 out_epoch;
	__u64 out_pid;
};

struct cyclelock_seal_req {
	__u64 addr;          /* Start VA (0 = seal all eligible anonymous VMAs in current->mm) */
	__u64 len;           /* Byte length when addr != 0 */
	__u64 pages_sealed;  /* Output: count of 4 KiB pages encrypted into SOFTLEAF_CYCLELOCK */
	__u64 pages_skipped; /* Output: already sealed / pinned / non-anon pages */
	__u64 tsc_cycles;    /* Output: RDTSCP cycles consumed by sealing */
	__u64 proc_epoch;    /* Output: active process epoch */
};

struct cyclelock_rotate_resp {
	__u64 old_epoch;
	__u64 new_epoch;
	__u64 pages_rekeyed;
	__u64 tsc_cycles;
};

struct cyclelock_status_info {
	__u32 api_version;
	__u32 sp800_90b_ok;
	__u32 golay_ok;
	__u32 kat_ok;
	__u32 avx2_active;
	__u32 hw_sme_active;
	__u32 rdpru_active;
	__u32 global_mode;       /* 0 = opt-in, 1 = all-processes */
	__u32 lockdown_active;
	__u32 rct_max;
	__u32 apt_max;
	__u32 stuck_cnt;
	__u64 global_epoch;
	__u64 rdrand_tsc_p50;
	__u64 rdseed_tsc_p50;
	__u64 crng_feeds;
	__u64 syscall_steps;
	__u64 sched_steps;
	__u64 kstack_draws;
	__u64 total_pages_sealed;
	__u64 total_code_pages_sealed;
	__u64 total_pages_decrypted;
	__u64 total_tamper_kills;
	__u64 active_blackbox_mms;
	/* Current calling process fields */
	__u32 proc_flags;
	__u32 proc_window_pages;
	__u64 proc_epoch;
	__u64 proc_sealed_pages;
	__u64 proc_gen_ctr;
	__u64 proc_total_encrypts;
	__u64 proc_total_decrypts;
};

struct cyclelock_audit_page_req {
	__u64 addr;             /* Page-aligned VA inside current->mm to inspect without decrypting */
	__u64 needle_u64;       /* Plaintext 8-byte pattern to verify absent in raw physical RAM */
	__u32 is_sealed;        /* Output: 1 if PTE is SOFTLEAF_CYCLELOCK */
	__u32 pattern_hits;     /* Output: occurrences of needle_u64 in raw physical RAM frame */
	__u32 shannon_h1_x1000; /* Output: Shannon H1 * 1000 bits/byte over raw 4096-byte frame */
	__u32 unique_bytes;     /* Output: distinct byte values present (0..256) */
	__u64 page_epoch;       /* Output: epoch bound to this page's MAC */
	__u64 page_gen;         /* Output: monotonic per-page encryption generation */
	__u8  tag[16];          /* Output: 128-bit Poly1305 authentication tag */
	__u8  raw_sample[64];   /* Output: first 64 raw bytes currently resting in physical RAM */
};

struct cyclelock_bitflip_req {
	__u64 addr;             /* Sealed VA inside current->mm */
	__u32 byte_offset;      /* Offset 0..4095 in raw physical RAM frame */
	__u32 bit_mask;         /* Non-zero bit mask to XOR into physical RAM byte */
};

struct cyclelock_alu_check_resp {
	__u32 passed;
	__u32 ops_verified;
	__u64 tsc_cycles;
	__u64 final_cycle;
	__u64 final_epoch;
};

#define CYCLELOCK_IOC_ENROLL_SELF    _IOWR(CYCLELOCK_IOC_MAGIC, 0x01, struct cyclelock_enroll_req)
#define CYCLELOCK_IOC_SEAL_NOW       _IOWR(CYCLELOCK_IOC_MAGIC, 0x02, struct cyclelock_seal_req)
#define CYCLELOCK_IOC_ROTATE_EPOCH   _IOR(CYCLELOCK_IOC_MAGIC,  0x03, struct cyclelock_rotate_resp)
#define CYCLELOCK_IOC_STATUS         _IOR(CYCLELOCK_IOC_MAGIC,  0x04, struct cyclelock_status_info)
#define CYCLELOCK_IOC_AUDIT_PAGE     _IOWR(CYCLELOCK_IOC_MAGIC, 0x05, struct cyclelock_audit_page_req)
#define CYCLELOCK_IOC_INJECT_BITFLIP _IOW(CYCLELOCK_IOC_MAGIC,  0x06, struct cyclelock_bitflip_req)
#define CYCLELOCK_IOC_ALU_SELFCHECK  _IOR(CYCLELOCK_IOC_MAGIC,  0x07, struct cyclelock_alu_check_resp)

#endif /* _UAPI_LINUX_CYCLELOCK_H */
