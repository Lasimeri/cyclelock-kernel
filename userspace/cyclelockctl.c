/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "uapi/linux/cyclelock.h"

static void print_status(const struct cyclelock_status_info *st)
{
	printf("CycleLock Kernel Telemetry (API v%u)\n", st->api_version);
	printf("  Crypto Core    : ChaCha20-Poly1305 + FIPS 202 SHA3-512 (Zero AES-256)\n");
	printf("  Self-Tests     : KAT=%s  Golay24=%s  SP800-90B=%s (RCT=%u APT=%u stuck=%u)\n",
	       st->kat_ok ? "PASS" : "FAIL",
	       st->golay_ok ? "PASS" : "FAIL",
	       st->sp800_90b_ok ? "PASS" : "WARN",
	       st->rct_max, st->apt_max, st->stuck_cnt);
	printf("  Silicon Accel  : AVX2=%u  HW_SME=%u  RDPRU=%u  RDRAND_p50=%" PRIu64 "  RDSEED_p50=%" PRIu64 "\n",
	       st->avx2_active, st->hw_sme_active, st->rdpru_active,
	       (uint64_t)st->rdrand_tsc_p50, (uint64_t)st->rdseed_tsc_p50);
	printf("  Policy         : mode=%s  lockdown=%u\n",
	       st->global_mode ? "all" : "optin", st->lockdown_active);
	printf("  Global Ratchet : epoch=%" PRIu64 "  crng_feeds=%" PRIu64 "\n",
	       (uint64_t)st->global_epoch, (uint64_t)st->crng_feeds);
	printf("  Execution Steps: syscalls=%" PRIu64 "  sched_switches=%" PRIu64 "  kstack_draws=%" PRIu64 "\n",
	       (uint64_t)st->syscall_steps, (uint64_t)st->sched_steps,
	       (uint64_t)st->kstack_draws);
	printf("  Memory Engine  : blackbox_mms=%" PRIu64 "  sealed=%" PRIu64 " (code=%" PRIu64 ")  decrypted=%" PRIu64 "  tamper_kills=%" PRIu64 "\n",
	       (uint64_t)st->active_blackbox_mms,
	       (uint64_t)st->total_pages_sealed,
	       (uint64_t)st->total_code_pages_sealed,
	       (uint64_t)st->total_pages_decrypted,
	       (uint64_t)st->total_tamper_kills);
	if (st->proc_flags & CL_FLAG_ACTIVE) {
		printf("  Current Process: flags=0x%x  epoch=%" PRIu64 "  sealed_pages=%" PRIu64 "  gen=%" PRIu64 "\n",
		       st->proc_flags, (uint64_t)st->proc_epoch,
		       (uint64_t)st->proc_sealed_pages, (uint64_t)st->proc_gen_ctr);
	}
}

int main(int argc, char **argv)
{
	const char *cmd = (argc > 1) ? argv[1] : "status";
	int fd = open(CYCLELOCK_DEV_PATH, O_RDWR);

	if (fd < 0) {
		fprintf(stderr, "cyclelockctl: failed to open %s: %s\n",
			CYCLELOCK_DEV_PATH, strerror(errno));
		return 1;
	}

	if (strcmp(cmd, "status") == 0) {
		struct cyclelock_status_info st;

		if (ioctl(fd, CYCLELOCK_IOC_STATUS, &st) != 0) {
			perror("CYCLELOCK_IOC_STATUS");
			close(fd);
			return 1;
		}
		print_status(&st);
	} else if (strcmp(cmd, "alu") == 0) {
		struct cyclelock_alu_check_resp resp;

		if (ioctl(fd, CYCLELOCK_IOC_ALU_SELFCHECK, &resp) != 0) {
			perror("CYCLELOCK_IOC_ALU_SELFCHECK");
			close(fd);
			return 1;
		}
		printf("Kernel Masked ALU Check: %s (ops=%u cycles=%" PRIu64 " epoch=%" PRIu64 ")\n",
		       resp.passed ? "PASS" : "FAIL", resp.ops_verified,
		       (uint64_t)resp.tsc_cycles, (uint64_t)resp.final_epoch);
		close(fd);
		return resp.passed ? 0 : 1;
	} else if (strcmp(cmd, "secfs") == 0) {
		FILE *f = fopen("/sys/kernel/security/cyclelock/status", "r");
		char buf[512];

		if (!f) {
			perror("/sys/kernel/security/cyclelock/status");
			close(fd);
			return 1;
		}
		while (fgets(buf, sizeof(buf), f))
			fputs(buf, stdout);
		fclose(f);
	} else {
		fprintf(stderr, "Usage: %s [status|alu|secfs]\n", argv[0]);
		close(fd);
		return 2;
	}

	close(fd);
	return 0;
}
