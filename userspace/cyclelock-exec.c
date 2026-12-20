/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * cyclelock-exec: Launch any unmodified Linux/CachyOS binary inside a
 * CycleLock Blackbox execution environment (real-time dormant RAM encryption,
 * anti-ptrace, anti-coredump, child inheritance).
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "uapi/linux/cyclelock.h"

int main(int argc, char **argv)
{
	uint32_t flags = CL_FLAG_ACTIVE | CL_FLAG_SEAL_ON_SCHED |
			 CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP |
			 CL_FLAG_INHERIT_CHILDREN | CL_FLAG_ENCRYPT_CODE;
	uint32_t win = 64;
	int argi = 1;
	int fd;
	struct cyclelock_enroll_req req;

	while (argi < argc) {
		if (strcmp(argv[argi], "--window") == 0 && argi + 1 < argc) {
			win = (uint32_t)strtoul(argv[argi + 1], NULL, 10);
			argi += 2;
		} else if (strcmp(argv[argi], "--no-sched-seal") == 0) {
			flags &= ~CL_FLAG_SEAL_ON_SCHED;
			argi += 1;
		} else if (strcmp(argv[argi], "--") == 0) {
			argi += 1;
			break;
		} else {
			break;
		}
	}

	if (argi >= argc) {
		fprintf(stderr, "Usage: %s [--window N] [--no-sched-seal] -- <command> [args...]\n",
			argv[0]);
		return 2;
	}

	fd = open(CYCLELOCK_DEV_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "cyclelock-exec: cannot open %s (%s) -- are you booted into linux-cyclelock?\n",
			CYCLELOCK_DEV_PATH, strerror(errno));
		return 1;
	}

	memset(&req, 0, sizeof(req));
	req.flags = flags;
	req.window_pages = win;
	if (ioctl(fd, CYCLELOCK_IOC_ENROLL_SELF, &req) != 0) {
		fprintf(stderr, "cyclelock-exec: CYCLELOCK_IOC_ENROLL_SELF failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);

	execvp(argv[argi], &argv[argi]);
	fprintf(stderr, "cyclelock-exec: execvp(%s) failed: %s\n",
		argv[argi], strerror(errno));
	return 127;
}
