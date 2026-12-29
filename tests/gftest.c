// SPDX-License-Identifier: GPL-2.0-only
/*
 * gftest: triggers for the QEMU acceptance test (built static).
 *   gftest traceme          a child asks to be traced (PTRACE_TRACEME)
 *   gftest segv             write through a NULL pointer
 *   gftest forkfail         RLIMIT_NPROC 0, then fork (run as non-root)
 *   gftest movemount DIR    fsopen/fsmount a tmpfs and move_mount it on DIR
 *
 * Copyright (C) 2026 Jeremy Anderson <info@dcos.net>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "traceme")) {
		pid_t pid = fork();
		int st;

		if (pid == 0)
			_exit(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0 ? 0 : 1);
		waitpid(pid, &st, 0);
		return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
	}
	if (argc == 2 && !strcmp(argv[1], "segv")) {
		volatile int *p = NULL;

		*p = 1;
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "forkfail")) {
		struct rlimit r = { 0, 0 };
		pid_t pid;

		setrlimit(RLIMIT_NPROC, &r);
		pid = fork();
		if (pid == 0)
			_exit(0);
		return pid < 0 && errno == EAGAIN ? 0 : 1;
	}
	if (argc == 3 && !strcmp(argv[1], "movemount")) {
		int fs = (int)syscall(SYS_fsopen, "tmpfs", 0), mnt;

		if (fs < 0 || syscall(SYS_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0)) {
			perror("gftest: fsopen/fsconfig");
			return 2;
		}
		mnt = (int)syscall(SYS_fsmount, fs, 0, 0);
		if (mnt < 0) {
			perror("gftest: fsmount");
			return 2;
		}
		if (syscall(SYS_move_mount, mnt, "", AT_FDCWD, argv[2], MOVE_MOUNT_F_EMPTY_PATH)) {
			perror("gftest: move_mount");
			return 1;
		}
		return 0;
	}
	fprintf(stderr, "usage: gftest traceme|segv|forkfail|movemount DIR\n");
	return 2;
}
