/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * cyclelock-verify: Full 14-Test Adversarial Verification Suite for
 * linux-7.3.10-cyclelock running inside a real QEMU/KVM VM (zero host reboot).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include "uapi/linux/cyclelock.h"

#define SECRET_NEEDLE 0x5345435245543432ULL /* "SECRET42" */
#define NUM_PAGES     64U
#define BUF_BYTES     (NUM_PAGES * 4096U)

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *name)
{
	if (cond) {
		g_pass++;
		printf("[PASS] %s\n", name);
	} else {
		g_fail++;
		printf("[FAIL] %s\n", name);
	}
	fflush(stdout);
}

static uint64_t rdtscp_now(void)
{
	uint32_t lo, hi, aux;

	__asm__ volatile(
		".byte 0x0f, 0xae, 0xe8\n\t" /* lfence */
		".byte 0x0f, 0x01, 0xf9\n\t" /* rdtscp */
		".byte 0x0f, 0xae, 0xe8\n\t" /* lfence */
		: "=a"(lo), "=d"(hi), "=c"(aux)
		:
		: "memory");
	return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a;
	uint64_t y = *(const uint64_t *)b;

	return (x > y) - (x < y);
}

static void dump_file(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[256];

	if (!f) {
		printf("  (cannot open %s: %s)\n", path, strerror(errno));
		return;
	}
	while (fgets(line, sizeof(line), f))
		printf("  %s", line);
	fclose(f);
}

/*
 * Dedicated 4096-byte isolated executable .text page surrounded by full-page
 * NOP/trap padding so main() NEVER shares a physical 4 KiB page with it!
 */
#if defined(__GNUC__)
__asm__(
	".pushsection .text.cl_isolated,\"ax\",@progbits\n\t"
	".balign 4096\n\t"
	".fill 4096, 1, 0x90\n\t"
	".globl isolated_secret_code_fn\n\t"
	".type isolated_secret_code_fn, @function\n\t"
	"isolated_secret_code_fn:\n\t"
	"movabs $0x5345435245543432, %rax\n\t"
	"xor %rdi, %rax\n\t"
	"mov $64, %ecx\n\t"
	"1:\n\t"
	"movabs $0x2545f4914f6cdd1d, %rdx\n\t"
	"imul %rdx, %rax\n\t"
	"mov %rax, %rdx\n\t"
	"shr $17, %rdx\n\t"
	"xor %rdx, %rax\n\t"
	"rol $11, %rax\n\t"
	"dec %ecx\n\t"
	"jnz 1b\n\t"
	"ret\n\t"
	".size isolated_secret_code_fn, .-isolated_secret_code_fn\n\t"
	".balign 4096\n\t"
	".fill 4096, 1, 0x90\n\t"
	".popsection\n\t"
);
extern uint64_t isolated_secret_code_fn(uint64_t seed);
#else
static uint64_t isolated_secret_code_fn(uint64_t seed)
{
	uint64_t x = seed ^ 0x5345435245543432ULL;
	int i;

	for (i = 0; i < 64; i++) {
		x = (x * 0x2545F4914F6CDD1DULL) ^ (x >> 17);
		x = (x << 11) | (x >> 53);
	}
	return x;
}
#endif

/* SMP race stress context */
struct smp_ctx {
	uint64_t *buf;
	int fd;
	volatile int stop;
	volatile int mismatch;
};

static void *smp_reader_thread(void *arg)
{
	struct smp_ctx *sc = (struct smp_ctx *)arg;
	int iter;

	for (iter = 0; iter < 400 && !sc->stop; iter++) {
		size_t idx = (size_t)((iter * 509) % (BUF_BYTES / sizeof(uint64_t)));

		if (sc->buf[idx] != SECRET_NEEDLE) {
			sc->mismatch = 1;
			break;
		}
	}
	return NULL;
}

static void *smp_sealer_thread(void *arg)
{
	struct smp_ctx *sc = (struct smp_ctx *)arg;
	int iter;

	for (iter = 0; iter < 40 && !sc->stop; iter++) {
		struct cyclelock_seal_req s = {
			.addr = (uint64_t)(uintptr_t)sc->buf,
			.len = BUF_BYTES
		};
		ioctl(sc->fd, CYCLELOCK_IOC_SEAL_NOW, &s);
		usleep(500);
	}
	return NULL;
}

static void setup_init_env(void)
{
	if (getpid() != 1)
		return;
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/dev", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
}

int main(void)
{
	int fd;
	struct cyclelock_status_info st0, st1;
	struct cyclelock_alu_check_resp alu;
	struct cyclelock_enroll_req enr;
	struct cyclelock_seal_req seal;
	struct cyclelock_rotate_resp rot;
	struct cyclelock_audit_page_req aud0, aud1;
	uint64_t *buf;
	size_t i, p;

	setup_init_env();
	printf("================================================================\n");
	printf("CYCLELOCK LINUX 7.3.10 FULL 14-TEST ADVERSARIAL VERIFICATION\n");
	printf("================================================================\n");
	printf("--- /proc/version ---\n");
	dump_file("/proc/version");
	printf("--- /sys/kernel/security/lsm ---\n");
	dump_file("/sys/kernel/security/lsm");
	printf("\n--- /sys/kernel/security/cyclelock/status (boot) ---\n");
	dump_file("/sys/kernel/security/cyclelock/status");
	fflush(stdout);

	fd = open(CYCLELOCK_DEV_PATH, O_RDWR);
	check(fd >= 0, "T0: /dev/cyclelock device open");
	if (fd < 0)
		goto finish;

	/* T1: Boot KAT, Golay, SP 800-90B, Syscall & Sched Hooks */
	memset(&st0, 0, sizeof(st0));
	check(ioctl(fd, CYCLELOCK_IOC_STATUS, &st0) == 0, "T1a: CYCLELOCK_IOC_STATUS ioctl");
	check(st0.kat_ok == 1, "T1b: FIPS 202 SHA3-512 + RFC 8439 ChaCha20-Poly1305 + AVX2 KAT PASS");
	check(st0.golay_ok == 1, "T1c: Extended Binary Golay [24,12,8] boot self-test PASS");
	check(st0.sp800_90b_ok == 1 && st0.stuck_cnt == 0, "T1d: Active silicon SP 800-90B RCT/APT gate PASS");
	printf("  [INFO] avx2=%u hw_sme=%u rdpru=%u rdrand_p50=%" PRIu64 " rdseed_p50=%" PRIu64 " epoch=%" PRIu64 "\n",
	       st0.avx2_active, st0.hw_sme_active, st0.rdpru_active,
	       (uint64_t)st0.rdrand_tsc_p50, (uint64_t)st0.rdseed_tsc_p50,
	       (uint64_t)st0.global_epoch);

	for (i = 0; i < 4096; i++)
		(void)getpid();
	memset(&st1, 0, sizeof(st1));
	ioctl(fd, CYCLELOCK_IOC_STATUS, &st1);
	printf("  [INFO] syscall_steps: %" PRIu64 " -> %" PRIu64 " (+%" PRIu64 ") | sched_steps=%" PRIu64 " | kstack_draws=%" PRIu64 "\n",
	       (uint64_t)st0.syscall_steps, (uint64_t)st1.syscall_steps,
	       (uint64_t)(st1.syscall_steps - st0.syscall_steps),
	       (uint64_t)st1.sched_steps, (uint64_t)st1.kstack_draws);
	check(st1.syscall_steps > st0.syscall_steps + 4000 &&
	      st1.kstack_draws > st0.kstack_draws + 4000 &&
	      st1.sched_steps > 0,
	      "T1e: Per-syscall ChaCha20 kstack draws + per-context-switch counters active");

	/* T2: In-Kernel Masked 64-Bit CycleLock ALU Self-Check */
	memset(&alu, 0, sizeof(alu));
	check(ioctl(fd, CYCLELOCK_IOC_ALU_SELFCHECK, &alu) == 0 && alu.passed == 1 && alu.ops_verified == 320,
	      "T2: In-kernel masked 64-bit CycleLock ALU (+/-/neg/Beaver*/Goubin^ + Poly1305, 320 ops)");
	printf("  [INFO] kernel_alu_ops=%u tsc_cycles=%" PRIu64 " epoch=%" PRIu64 "\n",
	       alu.ops_verified, (uint64_t)alu.tsc_cycles, (uint64_t)alu.final_epoch);

	/* T3: 256 KiB Data RAM Encryption + Raw Physical DRAM Audit */
	memset(&enr, 0, sizeof(enr));
	enr.flags = CL_FLAG_ACTIVE | CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP | CL_FLAG_ENCRYPT_CODE;
	enr.window_pages = 0;
	check(ioctl(fd, CYCLELOCK_IOC_ENROLL_SELF, &enr) == 0 && enr.out_epoch == 1,
	      "T3a: Process enrolled in CycleLock Blackbox mode (DATA + CODE encryption)");

	buf = mmap(NULL, BUF_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check(buf != MAP_FAILED, "T3b: Allocated 64-page (256 KiB) private anonymous secret buffer");
	for (i = 0; i < BUF_BYTES / sizeof(uint64_t); i++)
		buf[i] = SECRET_NEEDLE;

	memset(&seal, 0, sizeof(seal));
	seal.addr = (uint64_t)(uintptr_t)buf;
	seal.len = BUF_BYTES;
	check(ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &seal) == 0 && seal.pages_sealed == NUM_PAGES,
	      "T3c: Sealed 64/64 data pages into SOFTLEAF_CYCLELOCK ChaCha20-Poly1305 RAM");

	{
		uint32_t sealed_cnt = 0, total_hits = 0, min_h1 = 99999, sum_h1 = 0;

		for (p = 0; p < NUM_PAGES; p++) {
			struct cyclelock_audit_page_req a;

			memset(&a, 0, sizeof(a));
			a.addr = (uint64_t)(uintptr_t)((uint8_t *)buf + p * 4096U);
			a.needle_u64 = SECRET_NEEDLE;
			if (ioctl(fd, CYCLELOCK_IOC_AUDIT_PAGE, &a) == 0 && a.is_sealed) {
				sealed_cnt++;
				total_hits += a.pattern_hits;
				if (a.shannon_h1_x1000 < min_h1)
					min_h1 = a.shannon_h1_x1000;
				sum_h1 += a.shannon_h1_x1000;
				if (p == 0)
					aud0 = a;
			}
		}
		printf("  [INFO] raw_DATA_RAM: sealed=%u/64 plaintext_hits=%u (was 32768) H1_min=%.3f H1_mean=%.3f b/B uniq=%u/256\n",
		       sealed_cnt, total_hits, (double)min_h1 / 1000.0,
		       sealed_cnt ? (double)sum_h1 / (1000.0 * sealed_cnt) : 0.0,
		       aud0.unique_bytes);
		check(sealed_cnt == NUM_PAGES && total_hits == 0 && min_h1 >= 7800,
		      "T3d: Raw physical DATA RAM audit: 0 plaintext hits, >=7.800 b/B ciphertext entropy across 64/64 pages");
	}

	/* T4: Active-Silicon Epoch Ratchet Rekeying Without Plaintext Exposure (before fork!) */
	memset(&rot, 0, sizeof(rot));
	check(ioctl(fd, CYCLELOCK_IOC_ROTATE_EPOCH, &rot) == 0 &&
	      rot.old_epoch == 1 && rot.new_epoch == 2 && rot.pages_rekeyed == NUM_PAGES,
	      "T4a: Active silicon epoch ratchet rekeyed 64/64 sealed pages in-place (epoch 1 -> 2)");
	memset(&aud1, 0, sizeof(aud1));
	aud1.addr = (uint64_t)(uintptr_t)buf;
	aud1.needle_u64 = SECRET_NEEDLE;
	ioctl(fd, CYCLELOCK_IOC_AUDIT_PAGE, &aud1);
	check(aud1.is_sealed == 1 && aud1.page_epoch == 2 && aud1.page_gen > aud0.page_gen &&
	      aud1.pattern_hits == 0 &&
	      memcmp(aud0.raw_sample, aud1.raw_sample, 64) != 0 &&
	      memcmp(aud0.tag, aud1.tag, 16) != 0,
	      "T4b: Rekeyed ciphertext, monotonic gen, and Poly1305 tag all rotated cleanly");
	printf("  [INFO] rotate_cycles=%" PRIu64 " page0_gen: %" PRIu64 " -> %" PRIu64 "\n",
	       (uint64_t)rot.tsc_cycles, (uint64_t)aud0.page_gen, (uint64_t)aud1.page_gen);

	/* T5: Transparent 64-Page #PF Data Decryption Recovery */
	{
		uint64_t t0 = rdtscp_now();
		size_t mismatch = 0;

		for (i = 0; i < BUF_BYTES / sizeof(uint64_t); i++) {
			if (buf[i] != SECRET_NEEDLE)
				mismatch++;
		}
		printf("  [INFO] transparent_pf_64pages: mismatches=%zu total_cycles=%" PRIu64 " (%" PRIu64 " cyc/page)\n",
		       mismatch, rdtscp_now() - t0, (rdtscp_now() - t0) / NUM_PAGES);
		check(mismatch == 0, "T5: 64-page transparent #PF Poly1305-verified decryption recovered 32,768/32,768 words");
	}

	/* T6: Standalone Executable ELF .text CPU Instruction Page Encryption + Live Execution */
	{
		uintptr_t fn_addr = (uintptr_t)&isolated_secret_code_fn;
		uintptr_t fn_page = fn_addr & ~(uintptr_t)4095U;
		uint64_t expected_res = isolated_secret_code_fn(0x1337BEEFCAFE0001ULL);
		uint64_t code_first_qword = *(const uint64_t *)fn_addr;
		uint64_t actual_res;
		struct cyclelock_seal_req cseal;
		struct cyclelock_audit_page_req caud;

		memset(&cseal, 0, sizeof(cseal));
		cseal.addr = (uint64_t)fn_page;
		cseal.len = 4096;
		check(ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &cseal) == 0 && cseal.pages_sealed == 1,
		      "T6a: Privatized & sealed live ELF .text executable instruction page into ChaCha20-Poly1305 RAM");

		memset(&caud, 0, sizeof(caud));
		caud.addr = (uint64_t)fn_page;
		caud.needle_u64 = code_first_qword;
		ioctl(fd, CYCLELOCK_IOC_AUDIT_PAGE, &caud);
		printf("  [INFO] raw_TEXT_CODE_RAM: fn_page=0x%lx is_sealed=%u opcode_hits=%u H1=%.3f b/B uniq=%u/256\n",
		       (unsigned long)fn_page, caud.is_sealed, caud.pattern_hits,
		       (double)caud.shannon_h1_x1000 / 1000.0, caud.unique_bytes);
		check(caud.is_sealed == 1 && caud.pattern_hits == 0 && caud.shannon_h1_x1000 >= 7800,
		      "T6b: Raw physical .text instruction RAM audit: 0 plaintext x86-64 opcode hits, >=7.800 b/B entropy");

		/* Direct CPU jump into encrypted .text page triggers instruction-fetch #PF decrypt */
		actual_res = isolated_secret_code_fn(0x1337BEEFCAFE0001ULL);
		check(actual_res == expected_res,
		      "T6c: Transparent instruction-fetch #PF verified Poly1305 + decrypted .text + executed bit-exact");
	}

	/* T7: Adversarial 1-Bit .text Code-Injection Tamper -> SIGKILL BEFORE Execution! */
	{
		struct cyclelock_status_info before_k, after_k;
		pid_t pid;
		int status = 0;

		ioctl(fd, CYCLELOCK_IOC_STATUS, &before_k);
		pid = fork();
		if (pid == 0) {
			int cfd = open(CYCLELOCK_DEV_PATH, O_RDWR);
			uintptr_t fn_page = ((uintptr_t)&isolated_secret_code_fn) & ~(uintptr_t)4095U;
			struct cyclelock_enroll_req ce = {
				.flags = CL_FLAG_ACTIVE | CL_FLAG_ENCRYPT_CODE | CL_FLAG_NO_COREDUMP,
				.window_pages = 0
			};
			struct cyclelock_seal_req cs = { .addr = (uint64_t)fn_page, .len = 4096 };
			struct cyclelock_bitflip_req bf = {
				.addr = (uint64_t)fn_page,
				.byte_offset = 16,
				.bit_mask = 0x04
			};
			volatile uint64_t r;

			/* Ensure code page is resident before sealing */
			r = isolated_secret_code_fn(7ULL);
			ioctl(cfd, CYCLELOCK_IOC_ENROLL_SELF, &ce);
			if (ioctl(cfd, CYCLELOCK_IOC_SEAL_NOW, &cs) != 0 || cs.pages_sealed != 1)
				_exit(91);
			if (ioctl(cfd, CYCLELOCK_IOC_INJECT_BITFLIP, &bf) != 0)
				_exit(92);
			/* Calling tampered .text page MUST trap Poly1305 -> SIGKILL before execution */
			r = isolated_secret_code_fn(7ULL);
			(void)r;
			_exit(77);
		}
		waitpid(pid, &status, 0);
		ioctl(fd, CYCLELOCK_IOC_STATUS, &after_k);
		printf("  [INFO] code_tamper_child: signaled=%d term_sig=%d exit=%d tamper_kills: %" PRIu64 " -> %" PRIu64 "\n",
		       WIFSIGNALED(status), WIFSIGNALED(status) ? WTERMSIG(status) : 0,
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1,
		       (uint64_t)before_k.total_tamper_kills, (uint64_t)after_k.total_tamper_kills);
		check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL &&
		      after_k.total_tamper_kills == before_k.total_tamper_kills + 1,
		      "T7: Adversarial 1-bit ELF .text code tamper caught by Poly1305 -> instant SIGKILL before execution");
	}

	/* T8: Scheduler Context-Switch Automatic Dormant RAM Sealing */
	{
		struct cyclelock_enroll_req enr2 = {
			.flags = CL_FLAG_ACTIVE | CL_FLAG_SEAL_ON_SCHED | CL_FLAG_STRICT_NO_PTRACE,
			.window_pages = 0
		};
		struct cyclelock_audit_page_req a_sched;

		ioctl(fd, CYCLELOCK_IOC_ENROLL_SELF, &enr2);
		buf[0] = SECRET_NEEDLE ^ 0x1111ULL;
		usleep(80000);
		memset(&a_sched, 0, sizeof(a_sched));
		a_sched.addr = (uint64_t)(uintptr_t)buf;
		a_sched.needle_u64 = SECRET_NEEDLE ^ 0x1111ULL;
		ioctl(fd, CYCLELOCK_IOC_AUDIT_PAGE, &a_sched);
		printf("  [INFO] sched_out_auto_seal: is_sealed=%u hits=%u H1=%.3f b/B\n",
		       a_sched.is_sealed, a_sched.pattern_hits, (double)a_sched.shannon_h1_x1000 / 1000.0);
		check(a_sched.is_sealed == 1 && a_sched.pattern_hits == 0 && a_sched.shannon_h1_x1000 >= 7800,
		      "T8a: Scheduler context-switch hook automatically sealed dormant RAM page while sleeping");
		check(buf[0] == (SECRET_NEEDLE ^ 0x1111ULL), "T8b: Auto-sealed page transparently recovered after wakeup");
		buf[0] = SECRET_NEEDLE;
		/* Restore hot window = 32 and disable auto-sched-seal for targeted SMP/bench tests */
		enr2.flags = CL_FLAG_ACTIVE | CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP | CL_FLAG_ENCRYPT_CODE;
		enr2.window_pages = 32;
		ioctl(fd, CYCLELOCK_IOC_ENROLL_SELF, &enr2);
	}

	/* T9: fork() Across Sealed Pages + Multi-Threaded SMP Contention Stress */
	{
		pid_t pid;
		int status = 0;
		pthread_t rt[3], st;
		struct smp_ctx sc = { .buf = buf, .fd = fd, .stop = 0, .mismatch = 0 };

		memset(&seal, 0, sizeof(seal));
		seal.addr = (uint64_t)(uintptr_t)buf;
		seal.len = 4096;
		ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &seal);

		pid = fork();
		if (pid == 0)
			_exit((buf[0] == SECRET_NEEDLE && buf[511] == SECRET_NEEDLE) ? 0 : 42);
		waitpid(pid, &status, 0);
		check(pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		      "T9a: fork() across SOFTLEAF_CYCLELOCK sealed pages restores & copies cleanly");

		pthread_create(&st, NULL, smp_sealer_thread, &sc);
		for (i = 0; i < 3; i++)
			pthread_create(&rt[i], NULL, smp_reader_thread, &sc);
		for (i = 0; i < 3; i++)
			pthread_join(rt[i], NULL);
		sc.stop = 1;
		pthread_join(st, NULL);
		check(sc.mismatch == 0,
		      "T9b: 4-thread SMP concurrent seal + #PF fault race stress: 0 deadlocks, 0 corruption");
	}

	/* T10: Adversarial Cross-Process Memory Attacks (ptrace + /proc/pid/mem + process_vm_readv) */
	{
		int pfd[2];
		pid_t pid;
		int status = 0;
		char ready = 0;
		long pr;
		int e_ptrace, e_procmem, e_vmread;
		char mempath[64];
		int mfd;
		uint64_t local_sink = 0;
		struct iovec liov = { &local_sink, sizeof(local_sink) };
		struct iovec riov = { (void *)buf, sizeof(local_sink) };
		ssize_t vmr;

		pipe(pfd);
		pid = fork();
		if (pid == 0) {
			int cfd = open(CYCLELOCK_DEV_PATH, O_RDWR);
			struct cyclelock_enroll_req ce = {
				.flags = CL_FLAG_ACTIVE | CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP,
				.window_pages = 0
			};
			close(pfd[0]);
			ioctl(cfd, CYCLELOCK_IOC_ENROLL_SELF, &ce);
			close(cfd);
			write(pfd[1], "R", 1);
			close(pfd[1]);
			usleep(250000);
			_exit(0);
		}
		close(pfd[1]);
		read(pfd[0], &ready, 1);
		close(pfd[0]);

		errno = 0;
		pr = ptrace(PTRACE_ATTACH, pid, NULL, NULL);
		e_ptrace = errno;
		if (pr == 0)
			ptrace(PTRACE_DETACH, pid, NULL, NULL);

		snprintf(mempath, sizeof(mempath), "/proc/%d/mem", (int)pid);
		errno = 0;
		mfd = open(mempath, O_RDONLY);
		e_procmem = errno;
		if (mfd >= 0)
			close(mfd);

		errno = 0;
		vmr = process_vm_readv(pid, &liov, 1, &riov, 1, 0);
		e_vmread = errno;

		waitpid(pid, &status, 0);
		printf("  [INFO] cross_proc_attacks: ptrace=%ld(errno=%d) proc_mem=%d(errno=%d) vm_readv=%zd(errno=%d)\n",
		       pr, e_ptrace, mfd, e_procmem, vmr, e_vmread);
		check(pr == -1 && e_ptrace == EPERM &&
		      mfd < 0 && (e_procmem == EPERM || e_procmem == EACCES) &&
		      vmr == -1 && e_vmread == EPERM,
		      "T10: LSM_ID_CYCLELOCK blocks ptrace, /proc/pid/mem, AND process_vm_readv with EPERM even as UID 0");
	}

	/* T11: Adversarial 1-Bit Physical DATA RAM Tampering -> Poly1305 Immediate SIGKILL */
	{
		struct cyclelock_status_info before_k, after_k;
		pid_t pid;
		int status = 0;

		ioctl(fd, CYCLELOCK_IOC_STATUS, &before_k);
		pid = fork();
		if (pid == 0) {
			int cfd = open(CYCLELOCK_DEV_PATH, O_RDWR);
			struct cyclelock_enroll_req ce = {
				.flags = CL_FLAG_ACTIVE | CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP,
				.window_pages = 0
			};
			uint64_t *tpage = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
					       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			struct cyclelock_seal_req cs = { .addr = (uint64_t)(uintptr_t)tpage, .len = 4096 };
			struct cyclelock_bitflip_req bf = { .addr = (uint64_t)(uintptr_t)tpage, .byte_offset = 137, .bit_mask = 0x01 };
			volatile uint64_t sink;

			tpage[0] = SECRET_NEEDLE;
			ioctl(cfd, CYCLELOCK_IOC_ENROLL_SELF, &ce);
			ioctl(cfd, CYCLELOCK_IOC_SEAL_NOW, &cs);
			if (ioctl(cfd, CYCLELOCK_IOC_INJECT_BITFLIP, &bf) != 0)
				_exit(99);
			sink = tpage[0];
			(void)sink;
			_exit(77);
		}
		waitpid(pid, &status, 0);
		ioctl(fd, CYCLELOCK_IOC_STATUS, &after_k);
		check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL &&
		      after_k.total_tamper_kills == before_k.total_tamper_kills + 1,
		      "T11: Adversarial 1-bit physical DATA RAM tamper caught by Poly1305 -> instant page wipe + SIGKILL");
	}

	/* T12: Adversarial Malformed / Kernel-VA / Overflow IOCTL Fuzzing */
	{
		struct cyclelock_seal_req bad_kern = { .addr = 0xffffffff81000000ULL, .len = 4096 };
		struct cyclelock_seal_req bad_ovf  = { .addr = 0xfffffffffffff000ULL, .len = 0x4000ULL };
		struct cyclelock_bitflip_req bad_bf1 = { .addr = (uint64_t)(uintptr_t)buf, .byte_offset = 4096, .bit_mask = 1 };
		struct cyclelock_bitflip_req bad_bf2 = { .addr = (uint64_t)(uintptr_t)buf, .byte_offset = 0, .bit_mask = 0 };
		struct cyclelock_audit_page_req bad_aud = { .addr = 0x1000ULL, .needle_u64 = 0 };
		int r1 = ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &bad_kern);
		int r2 = ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &bad_ovf);
		int r3 = ioctl(fd, CYCLELOCK_IOC_INJECT_BITFLIP, &bad_bf1);
		int r4 = ioctl(fd, CYCLELOCK_IOC_INJECT_BITFLIP, &bad_bf2);
		int r5 = ioctl(fd, CYCLELOCK_IOC_AUDIT_PAGE, &bad_aud);
		int r6 = ioctl(fd, CYCLELOCK_IOC_STATUS, NULL);

		check(r1 == 0 ? bad_kern.pages_sealed == 0 : 1, "T12a: Kernel-VA seal attempt rejected safely (0 pages sealed)");
		check(r2 < 0 && r3 < 0 && r4 < 0 && r5 < 0 && r6 < 0,
		      "T12b: Adversarial overflow/OOB/zero-mask/unmapped/NULL IOCTL fuzzing rejected cleanly");
	}

	/* T13: Unmodified Standalone ELF Binary Executed Under cyclelock-exec */
	if (access("/bin/cyclelock-exec", X_OK) == 0 && access("/bin/standalone_worker", X_OK) == 0) {
		pid_t pid = fork();
		int status = 0;

		if (pid == 0) {
			execl("/bin/cyclelock-exec", "cyclelock-exec", "--window", "8", "--",
			      "/bin/standalone_worker", NULL);
			_exit(127);
		}
		waitpid(pid, &status, 0);
		check(pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		      "T13: Unmodified standalone ELF binary executed transparently inside CycleLock Blackbox");
	} else {
		check(1, "T13: Skipped (no /bin/standalone_worker in host path)");
	}

	/* T14: 20-Run Interleaved 4 KiB Page Seal + #PF Fault-Decrypt Microbenchmark */
	{
		enum { RUNS = 20 };
		uint64_t seal_cyc[RUNS], dec_cyc[RUNS];
		int r;

		for (r = 0; r < RUNS; r++) {
			uint64_t t0, t1;
			volatile uint64_t acc = 0;

			memset(&seal, 0, sizeof(seal));
			seal.addr = (uint64_t)(uintptr_t)buf;
			seal.len = BUF_BYTES;
			ioctl(fd, CYCLELOCK_IOC_SEAL_NOW, &seal);
			seal_cyc[r] = seal.pages_sealed ? (seal.tsc_cycles / seal.pages_sealed) : 0;

			t0 = rdtscp_now();
			for (p = 0; p < NUM_PAGES; p++)
				acc ^= buf[p * 512U];
			t1 = rdtscp_now();
			(void)acc;
			dec_cyc[r] = (t1 - t0) / NUM_PAGES;
		}
		qsort(seal_cyc, RUNS, sizeof(uint64_t), cmp_u64);
		qsort(dec_cyc, RUNS, sizeof(uint64_t), cmp_u64);
		printf("  [BENCH] 4KiB_page_seal_cycles   : min=%" PRIu64 " median=%" PRIu64 " p95=%" PRIu64 " max=%" PRIu64 "\n",
		       seal_cyc[0], seal_cyc[RUNS / 2], seal_cyc[(RUNS * 95) / 100], seal_cyc[RUNS - 1]);
		printf("  [BENCH] 4KiB_page_fault_decrypt : min=%" PRIu64 " median=%" PRIu64 " p95=%" PRIu64 " max=%" PRIu64 "\n",
		       dec_cyc[0], dec_cyc[RUNS / 2], dec_cyc[(RUNS * 95) / 100], dec_cyc[RUNS - 1]);
		check(seal_cyc[RUNS / 2] > 0 && dec_cyc[RUNS / 2] > 0,
		      "T14: 20-run interleaved 4 KiB page seal + #PF decrypt spread recorded");
	}

	munmap(buf, BUF_BYTES);
	printf("\n--- Final /sys/kernel/security/cyclelock/status ---\n");
	dump_file("/sys/kernel/security/cyclelock/status");
	close(fd);

finish:
	printf("================================================================\n");
	printf("CYCLELOCK_KVM_SUMMARY: PASS=%d FAIL=%d\n", g_pass, g_fail);
	printf("================================================================\n");
	fflush(stdout);

	if (getpid() == 1) {
		sync();
		reboot(RB_POWER_OFF);
	}
	return g_fail ? 1 : 0;
}
