# gidfence behaviour specification

This document is the only input for gidfence's code. It describes what
gidfence must do, in gidfence's own terms. The grsecurity 3.1 release for
Linux 4.9.24 was studied as a reference for which protections are useful;
its source text, structure, messages and setting names are not used.

## 1. Principles

- One stackable LSM, `gidfence`, registered after `yama`.
- Every control is inactive at boot. Nothing is tied to a fixed group
  number inside the kernel: a control is switched on by giving it a group.
- A group setting of `-1` means "off". Any other value is a GID in the
  initial user namespace (0 .. 2147483647).
- Membership means: the task's effective, filesystem or supplementary
  groups contain the GID (the kernel's `in_group_p()` view).
- A restriction cannot be shed inside a user namespace. The first time a
  task there changes its groups, the groups it held before are kept in its
  credentials, for good and for everything it starts, and count as
  membership for the settings that restrict: `net_none_gid`, `net_out_gid`,
  `net_in_gid`, `exec_trust_mode=1`, `exec_log=1`, `link_owner_gid`.
  Settings whose group grants something (`procnet_gid`,
  `user_isolation_gid`, `exec_trust_mode=2`) go by present membership.
- Settings live in `/proc/sys/kernel/gidfence/`, mode 0600, writable only
  with CAP_SYS_ADMIN.
- `locked`: once 1, every write to every setting fails with EPERM until
  reboot, including writes to `locked`, except from tasks in an
  administrator session (section 10). With no administrator password
  loaded the lock is one-way.

## 2. Network controls

| Setting | When the caller is a member | Refused operations |
|---------|-----------------------------|--------------------|
| `net_none_gid` | no network at all | creating any socket that is not AF_UNIX |
| `net_out_gid` | no outgoing connections | `connect()` to a non-AF_UNIX address; sending to a named address on a socket that is not AF_UNIX or AF_NETLINK (UDP, raw, TCP Fast Open); SCTP's connectx, added peer addresses and implicit connect |
| `net_in_gid` | no incoming connections | `bind()` to a non-AF_UNIX address; `listen()` and `accept()` on a non-AF_UNIX socket |

- Sockets the kernel creates for itself are never refused.
- A send without an address uses a connection that `connect()` or
  `accept()` allowed, and passes. A `net_out_gid` member can therefore
  answer TCP clients, but not UDP clients, HTTP/3 included.
- `net_in_gid` does not stop a member from receiving on a UDP socket that
  was never bound. Only `net_none_gid` takes the network away entirely.
- A refused call returns EACCES.

## 3. Execution trust

`exec_trust_gid` names a group; `exec_trust_mode` says how it is read:

| `exec_trust_mode` | Who is restricted |
|-------------------|-------------------|
| 0 | nobody (control off) |
| 1 | members of `exec_trust_gid` |
| 2 | everyone who is not a member of `exec_trust_gid` |

A restricted user may run a program, or map a file with execute
permission, only when the file sits in a **trusted directory**:

- the directory belongs to root;
- no one but root can write it: not writable by "other", and not writable
  by its group unless that group is root's group;
- the file itself is not writable by "other".

`exec_owner_dirs` (0/1) adds a second, weaker rule for every non-root user
who is not already restricted: the directory must belong to root or to the
user, and the same "no one else can write it" and file conditions apply.

- Root (real UID 0) is never restricted.
- Checked on `execve()`, on `mmap()` with PROT_EXEC of a file, and on
  `mprotect()` that adds PROT_EXEC to a file mapping not yet executable.
- A refused call returns EACCES.

## 4. Execution log

| `exec_log` | Logged executions |
|------------|-------------------|
| 0 | none |
| 1 | members of `exec_log_gid` |
| 2 | everyone |

Each record names the program's path and its argument list (argv only,
never the environment). At most 200 bytes of arguments are read and the
escaped list is capped at 280 bytes. Spaces inside an argument, quotes,
backslashes and non-printable bytes are written as `\xNN`, so a record is
always one line and argument boundaries stay visible.

## 5. Symlink ownership

`link_owner_gid` (-1 or GID). A member who opens a file through one or more
symbolic links succeeds only when every link on the way belongs to the
owner of the file finally opened. Links with different owners can never
all match, so such a path is refused outright.

- Checked once, when the file is opened (open, openat, execve); a file the
  open itself creates is not checked.
- Ownership is compared as the mount presents it (ID-mapped mounts).
- The check is race-free: it uses the links the kernel actually followed.
- A refused open returns EACCES.

## 6. Directory-change log

`chdir_log` (0/1). When 1, every change of the working directory by a task
that `exec_log` would log (section 4) is recorded with the full path of the
new directory: chdir(), fchdir(), and setns() into a mount namespace.

## 7. /proc/<pid>/net access

`procnet_gid` (-1 or GID). When set, files under `/proc/<pid>/net` and
`/proc/<pid>/task/<tid>/net` (which `/proc/net` resolves to) open only for
root and members of the group. Everyone else gets EACCES.

## 8. Chroot hardening

`chroot_harden` (0/1). A task counts as chrooted when its root directory
is not the root directory of its PID namespace's init. A task started by a
chrooted task stays chrooted for good, in a new PID namespace too. (Tasks
started after entering a container's namespaces are not: their root is the
root of their mount namespace.) When the setting is 1, chrooted tasks may
not:

| Operation | Reason code |
|-----------|-------------|
| mount anything (mount, move_mount) | `chroot-mount` |
| pivot_root | `chroot-pivot` |
| chroot again | `chroot-nested` |
| enter a mount namespace with setns() | `chroot-setns` |
| create block or character device nodes | `chroot-devnode` |
| set the setuid or setgid bit on a non-directory | `chroot-setid` |
| send signals to tasks with a different root | `chroot-signal` |
| ptrace, or pass a ptrace access check on, tasks with a different root | `chroot-ptrace` |
| use CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_BOOT, CAP_SYS_TIME, CAP_SYSLOG, CAP_MAC_ADMIN | `chroot-capability` |

Refused operations return EPERM. Signals a chrooted task sends to itself or
its own children inside the chroot are unaffected, since they share the
root; signals the kernel raises itself (SIGCHLD, SIGPIPE and the like) are
never refused.

The kernel lets read-only `/proc/<pid>` access (environ, maps) through for
callers holding CAP_PERFMON or CAP_SYS_ADMIN even when the ptrace check
refuses; that rule is the kernel's and gidfence leaves it in place.
Attach-mode access (`/proc/<pid>/mem`, PTRACE_ATTACH) has no such
exception.

## 9. Audit records

Five switches (0/1), each off at boot, record events that are allowed;
they refuse nothing.

| Setting | Records (`action=`) | Event pairs |
|---------|---------------------|-------------|
| `mount_log` | `mount` for mount(2) and move_mount(2) once permitted, `umount` | `kind` (`new`, `remount`, `bind`, `bind-remount`, `move`, `propagation`, `move-mount`), `path`, `source`, `fstype`, `flags` |
| `ptrace_log` | `ptrace` for attach-mode access (PTRACE_ATTACH, PTRACE_SEIZE, /proc/<pid>/mem) and PTRACE_TRACEME | `kind` (`attach`, `traceme`), `target_pid`/`target_comm`/`target_uid` or `tracer_pid`/`tracer_comm`/`tracer_uid` |
| `settime_log` | `settime` for settimeofday, clock_settime on CLOCK_REALTIME, adjtimex with ADJ_SETOFFSET | `sec`, `nsec`, `tz_minuteswest` when given |
| `signal_log` | `signal` when a signal whose default action dumps core kills a task | `sig`, `code`, and `addr` for faults the kernel raised (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP with a positive si_code) |
| `forkfail_log` | `forkfail` when fork/clone fails (not when a pending signal restarts it) | `err` (negative errno) |

Read-mode ptrace checks (/proc/<pid>/status, ps) are not recorded, nor
are checks the kernel marks as not to be audited.

## 10. Administration

The administrator password lets root change settings after `locked=1`
without a reboot.

- Key: PBKDF2-HMAC-SHA256(password, salt, iterations), 32 bytes, derived
  in userland. The kernel holds only the salt, the iteration count and
  the verifier SHA-256(key); the password and the key are never stored.
- Interface: `/sys/kernel/security/gidfence/admin`, mode 0600, every
  operation needs CAP_SYS_ADMIN. Commands written to it:
  - `verifier ITERATIONS SALT_HEX DIGEST_HEX`: load a verifier
    (10000 .. 100000000 iterations, 16 .. 64 bytes of salt). Allowed while
    unlocked or from an administrator session; else EPERM with
    `reason=config-locked setting=verifier`.
  - `clear`: remove the verifier, under the same rule.
  - `login KEY_HEX [SECONDS]`: open a session for the writing task if
    SHA-256(key) matches (constant-time comparison); SECONDS 1 .. 86400,
    default 900. A wrong key fails with EACCES, records
    `op=admin reason=admin-password`, and holds the command lock for
    2 seconds, so guesses run one at a time at that pace. With no verifier
    loaded, login fails with ENOKEY.
  - `logout`: end every session at once.
- A session belongs to the task that logged in and is inherited by the
  tasks it creates afterwards. It ends when its time runs out or at any
  `logout`.
- Reading the file shows `verifier=loaded iterations=N salt=HEX` or
  `verifier=none`, then `admin=yes seconds=N` or `admin=no` for the
  reader; the verifier digest is never shown.
- Records: `action=admin event=` `verifier-loaded`, `verifier-cleared`,
  `login` (with `seconds`), `logout`.

## 11. User isolation of processes

`user_isolation` (0/1) and `user_isolation_gid` (group, `-1` off). With
`user_isolation=1`, /proc shows a task only:

- its own thread group;
- processes whose real or effective UID equals its filesystem UID.

`ps`, `top` and `pgrep` then list only the user's own processes. Kernel
threads (kthreadd and every thread it starts) are hidden from every user
but root, members of `user_isolation_gid` included. Members of
`user_isolation_gid` see every other process. Root (filesystem UID 0)
sees everything.

A hidden process is left out of /proc listings, and looking up
`/proc/<pid>` by number, stat() and open() fail with ENOENT as for a PID
that does not exist. This is a visibility rule applied to every /proc
listing, so it makes no records. It does not hide PIDs that appear
elsewhere (cgroup.procs files, the parent PID in a task's own status),
and kill(2) answers EPERM rather than ESRCH for another user's process,
as without gidfence.

## 12. Log records

- One line per event, prefixed `gidfence:`, as `key=value` pairs; values
  that may contain spaces are double-quoted.
- Every record carries: `action` (`deny`, `exec`, `chdir`, `mount`,
  `umount`, `ptrace`, `settime`, `signal`, `forkfail` or `admin`), `pid`,
  `comm`, `exe`, `uid`, `euid`, `gid`, `egid`, then the same for the
  parent as `ppid`, `pcomm`, `pexe`, `puid`. Records made while another
  task is locked (ptrace) give `pexe="-"`.
- Denials add `op` (`socket`, `bind`, `listen`, `accept`, `connect`, `sendmsg`,
  `exec`, `mmap`, `mprotect`, `open`, `mount`, `move_mount`, `pivot_root`,
  `chroot`, `setns`, `mknod`, `chmod`, `kill`, `ptrace`, `capable`, `sysctl`,
  `admin`) and `reason` (a short kebab-case code), plus `path` or
  `family` where relevant.
- Denials are rate limited to 10 per 5 seconds with the kernel's standard
  ratelimit; suppressed counts are reported by it. `signal` and
  `forkfail` records share a second limit of 10 per 5 seconds, since a
  crashing or fork-bombing program can produce them without end. Exec,
  chdir, mount, ptrace, settime and admin records are not rate limited
  (they are an audit trail).
- A record always fits one kernel log line (under 1024 bytes): the path
  pair is capped at 240 bytes, a mount source at 128 and each executable
  path at 120.

## 13. Reason codes

| Code | Meaning |
|------|---------|
| `net-none-group` | socket creation by a `net_none_gid` member |
| `net-out-group` | outgoing connection or addressed send by a `net_out_gid` member |
| `net-in-group` | bind/listen/accept by a `net_in_gid` member |
| `dir-not-root` | restricted user; directory not owned by root |
| `dir-not-root-or-owner` | `exec_owner_dirs`; directory owned by another user |
| `dir-other-writable` | directory writable by other |
| `dir-group-writable` | directory writable by a non-root group |
| `file-other-writable` | file writable by other |
| `link-owner-mismatch` | a link on the path is not owned by the file's owner |
| `procnet-group` | /proc/<pid>/net opened by a non-member |
| `chroot-*` | see section 8 |
| `config-locked` | write to a setting (or `verifier`, `clear`) after `locked=1`, outside an administrator session |
| `admin-password` | `login` with a key that does not match the verifier |

## 14. What it does and does not stop

Meant for: an ordinary user or service account that is a member of a
restricted group and has no capabilities in the initial user namespace.

Not a barrier against:

- **Root.** Root can load a kernel module or boot another kernel, and can
  attach to an administrator's shell where nothing else forbids it.
  `locked=1` protects the settings from mistakes and from programs without
  those means; to hold against root it needs enforced module signatures,
  kernel lockdown and `kernel.kexec_load_disabled=1`.
- **Scripts.** Execution trust judges the files that are executed or
  mapped. A trusted interpreter may read a script from anywhere.
- **Socket lists over netlink.** `procnet_gid` closes the files under
  `/proc/<pid>/net`; `ss` asks the kernel by another way.
- **A flooded log.** Exec records have no limit and share the kernel log
  buffer, so a busy or hostile program can push older ones out. Send the
  log elsewhere as it is written. The records hold program arguments,
  passwords given on a command line included.

## 15. Not part of gidfence

- grsecurity's role-based access control (RBAC, gradm).
- RAP and every other PaX control-flow or memory feature (OpenPaX and
  mainline cover the memory side; RAP is claimed as patented).
