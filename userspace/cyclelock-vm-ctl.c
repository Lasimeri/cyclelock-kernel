/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * cyclelock-vm-ctl: Minimal VM-overlay-only setuid dispatcher installed inside
 * the ephemeral CycleLock VM ext4 overlay (/dev/vda, never setuid on host).
 * Allows starting/stopping cyclelock-kde.service on tty1 from /dev/hvc0
 * without touching host /etc/sudoers.d (0750 root:root over RO 9p).
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char *envp[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

	if (argc != 2) {
		fprintf(stderr, "usage: cyclelock-vm-ctl <start-kde|stop-kde|verify>\n");
		return 2;
	}
	if (setgid(0) != 0 || setuid(0) != 0) {
		perror("cyclelock-vm-ctl: setuid(0)");
		return 1;
	}
	if (strcmp(argv[1], "start-kde") == 0) {
		char *args[] = { "/usr/bin/systemctl", "restart", "--no-block",
				 "cyclelock-kde.service", NULL };
		execve(args[0], args, envp);
	} else if (strcmp(argv[1], "stop-kde") == 0) {
		char *args[] = { "/usr/bin/systemctl", "stop",
				 "cyclelock-kde.service", NULL };
		execve(args[0], args, envp);
	} else if (strcmp(argv[1], "verify") == 0) {
		char *args[] = { "/usr/local/bin/cyclelock-verify", NULL };
		execve(args[0], args, envp);
	} else {
		fprintf(stderr, "cyclelock-vm-ctl: unknown action '%s'\n", argv[1]);
		return 2;
	}
	perror("cyclelock-vm-ctl: execve");
	return 1;
}
