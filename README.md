# GidFence

**Security policy by group membership, for Linux 6.18 LTS.**

GidFence is a stackable Linux Security Module. Put a user in a group, and the
kernel restricts that user: no network, no programs from writable directories,
no view of other users' processes, a record of everything they run. Nothing is
on until a policy turns it on, and once the policy is applied it is locked.

It is the group-policy half of a hardened kernel. For the memory half, run it
together with **[OpenPaX](https://github.com/edera-dev/linux-openpax)** (see
[Use it with OpenPaX](#use-it-with-openpax)).

GidFence is developed for [OscillateOS](https://oscillateos.org/), a
source-based GNU/Linux forked from Source Mage, where it ships as two
6.18.71 kernels with OpenPaX built in.

---

## Contents

- [What it does](#what-it-does)
- [Use it with OpenPaX](#use-it-with-openpax)
- [The patches](#the-patches)
- [Building](#building)
- [Settings](#settings)
- [Kernel log records](#kernel-log-records)
- [Administration after the lock](#administration-after-the-lock)
- [Userland: gfadm and gfpax](#userland-gfadm-and-gfpax)
- [What it does not stop](#what-it-does-not-stop)
- [Where it comes from](#where-it-comes-from)
- [What it is not](#what-it-is-not)
- [Testing](#testing)
- [Credits](#credits)
- [License](#license)

## What it does

Every control is switched on by giving it a group. Members of that group get
the restriction; nobody else notices anything.

| Control | Members of the group... |
|---|---|
| No network | can create only AF_UNIX sockets |
| No outgoing connections | cannot `connect()` or send to an address outside AF_UNIX (so no answers over UDP or HTTP/3 either) |
| No incoming connections | cannot `bind()`, `listen()` or `accept()` outside AF_UNIX |
| Trusted execution | run and map code only from root-owned directories nobody else can write (or invert it: everyone *outside* the group is restricted) |
| Owner directories | (every other non-root user) run programs only from root's or their own directories that nobody else can write, so no program file in `/tmp` runs (scripts: see [What it does not stop](#what-it-does-not-stop)) |
| Exec log | have every program they start recorded, with its arguments; optionally their directory changes too |
| Symlink owner match | open a file through a symlink only when the link and the file have the same owner, checked race-free on the links the kernel followed |
| `/proc/<pid>/net` | is readable only by root and members |
| User isolation | (when on) each user sees only their own processes in `/proc`, `ps` and `top`; kernel threads are visible to root only; members see everyone |
| Chroot hardening | (when on) programs in a chroot cannot mount, pivot, chroot again, make device nodes, set setuid bits, enter another mount namespace, signal or trace outside it, or use the listed system capabilities |
| Audit records | mounts, ptrace attaches, clock changes, programs killed by a crash signal and failed forks are recorded; nothing is refused |
| Lock | once set, no setting changes until reboot, except from a password-protected administrator session |

A restricted user cannot leave the group from inside a user namespace: the
groups held before are kept and still count.

No group number is built into the kernel. Everything is off at boot until
userland names the groups and locks the settings.

## Use it with OpenPaX

GidFence decides **who may do what**. It does not protect memory. Run it on a
kernel that also carries **OpenPaX**, and treat that as the recommended setup:

- **Non-executable pages (PAGEEXEC)** and **W^X (MPROTECT)** stop the classic
  memory-corruption exploits that turn a bug into running code. A process
  GidFence fences in should not be able to write its own way out.
- **Address-space randomization (RANDMMAP)** makes the exploits that remain
  much harder to aim.
- **Per-program marks** (`user.pax.flags`) give JIT compilers such as browsers,
  Java and Node the one exception they need, without weakening everything else.

The two fit together without conflict: GidFence is a stackable LSM working on
groups, files and sockets; OpenPaX works on memory mappings. Every GidFence
kernel OscillateOS ships is built **OpenPaX first, then GidFence**, and the
patches here apply on top of the OpenPaX 6.18 LTS series as they do on plain
6.18.71.

GidFence builds and runs without OpenPaX, but a group policy without memory
protection leaves the front door locked and the windows open. **Use OpenPaX.**

For control-flow integrity, use mainline's own: `CONFIG_CFI_CLANG` (kCFI) and
Intel CET IBT (`CONFIG_X86_KERNEL_IBT`).

## The patches

A `git format-patch` series for **Linux 6.18.71**:

| Patch | Adds |
|---|---|
| `0001` | the LSM itself: per-group network gates, trusted execution, owner directories, the exec log, the sysctl lock |
| `0002` | symlink owner match, the chdir log, `/proc/<pid>/net` access, chroot hardening |
| `0003` | audit records for mounts, ptrace, clock changes, crash signals and failed forks |
| `0004` | the administrator password and sessions after the lock (securityfs) |
| `0005` | user isolation of processes in `/proc` |
| `0006` | group restrictions that hold in user namespaces, `net_out` on sends, chroot state that stays with a task |

Most of GidFence lives in `security/gidfence/` and uses standard LSM hooks.
A few controls need a small call from core kernel code, because no LSM hook
sees the event. They are declared in `include/linux/gidfence.h`:

| File | Call |
|---|---|
| `fs/namei.c` | symlink owner match in `do_open()` |
| `fs/namespace.c` | no `setns()` out of a chroot, in `mntns_install()` |
| `fs/fs_struct.c` | the chdir log in `set_fs_pwd()` |
| `kernel/signal.c` | the crash-signal record in `get_signal()` |
| `kernel/fork.c` | the failed-fork record in `kernel_clone()` |
| `fs/proc/base.c` | user isolation in `has_pid_permissions()`, `proc_pid_permission()` and `proc_pid_lookup()` |

GidFence registers as `LSM_ID_GIDFENCE` (190, out of tree).

## Building

With OpenPaX (recommended):

```sh
tar -xf linux-6.18.71.tar.xz && cd linux-6.18.71
for p in /path/to/openpax-6.18/*.patch; do patch -p1 < "$p"; done
for p in /path/to/gidfence/0*.patch;     do patch -p1 < "$p"; done
```

Then in the kernel configuration:

```
CONFIG_SECURITY=y
CONFIG_SECURITY_PATH=y
CONFIG_SECURITYFS=y
CONFIG_SECURITY_GIDFENCE=y
CONFIG_LSM="landlock,lockdown,yama,gidfence,loadpin,safesetid,bpf"
```

`gidfence` must be in `CONFIG_LSM` (or `lsm=` on the kernel command line) to
start. On a plain 6.18.71 the series applies and builds the same way; leave out
the OpenPaX step only if you have a reason to.

The series also applies on 6.18 with RSBAC and OpenPaX together, without
conflicts. RSBAC is not an LSM and makes its own decisions beside the hooks; an
operation has to pass both.

## Settings

All settings live in `/proc/sys/kernel/gidfence/`. Files are mode 0600 and
writes need `CAP_SYS_ADMIN`. `-1` means off.

| Setting | Values | Effect |
|---|---|---|
| `net_none_gid` | -1 or GID | members: only AF_UNIX sockets |
| `net_out_gid` | -1 or GID | members: no `connect()` or addressed send outside AF_UNIX (netlink sends pass) |
| `net_in_gid` | -1 or GID | members: no `bind`/`listen`/`accept` outside AF_UNIX |
| `exec_trust_mode` | 0 off, 1 members, 2 non-members | who runs and maps code only from root-owned, unwritable directories |
| `exec_trust_gid` | -1 or GID | the group `exec_trust_mode` refers to |
| `exec_owner_dirs` | 0/1 | every other non-root user: root's or their own directories only |
| `exec_log` | 0 off, 1 members of `exec_log_gid`, 2 everyone | one record per `execve`, with arguments (200 bytes, escaped) |
| `exec_log_gid` | -1 or GID | the group `exec_log=1` records |
| `chdir_log` | 0/1 | also record `chdir`/`fchdir` for the tasks `exec_log` selects |
| `link_owner_gid` | -1 or GID | members: symlinks only when every link has the file's owner |
| `procnet_gid` | -1 or GID | `/proc/<pid>/net` only for root and members |
| `user_isolation` | 0/1 | each user sees only their own processes; kernel threads root-only |
| `user_isolation_gid` | -1 or GID | members see every user's processes |
| `chroot_harden` | 0/1 | chroot restrictions |
| `mount_log` `ptrace_log` `settime_log` `signal_log` `forkfail_log` | 0/1 | audit records (refuse nothing) |
| `locked` | 0/1 | freeze every setting until reboot, or an administrator session |

Name your groups as system groups (below the 1000+ user range), write their
GIDs, then write `locked=1`. `gfadm apply` does all of that from a policy file.

## Kernel log records

Every record is one `key=value` line starting with `gidfence:`, naming the
task, its executable, its IDs and its parent:

```
gidfence: action=deny op=connect reason=net-out-group family=2 pid=812 comm="curl" exe="/usr/bin/curl" uid=1000 euid=1000 gid=1003 egid=1003 ppid=790 pcomm="bash" pexe="/bin/bash" puid=1000
```

The `reason=` code names the rule that fired: `net-out-group`,
`dir-other-writable`, `link-owner-mismatch`, `procnet-group`, `chroot-mount`,
`config-locked`, `admin-password` and others.

- Refusals log at `KERN_ALERT`, at most 10 per 5 seconds.
- Exec, chdir, mount, ptrace, clock and admin records log at `KERN_INFO` and
  are never rate limited: they are the audit trail.
- Crash-signal and failed-fork records log at `KERN_NOTICE`, 10 per 5 seconds.

## Administration after the lock

Without a password, `locked=1` is one-way until reboot. With one loaded, root
can change settings in an administrator session without rebooting.

The kernel keeps only a PBKDF2-HMAC-SHA256 verifier (salt, iteration count and
the SHA-256 of the derived key) behind `/sys/kernel/security/gidfence/admin`,
readable by `CAP_SYS_ADMIN` only. A session lasts 900 seconds by default and is
inherited by the shell or command it runs. A wrong password costs 2 seconds and
leaves a record.

## Userland: gfadm and gfpax

`gfadm` and `gfpax` are the GidFence tools (C, no dependencies beyond libc).
Source: [`gfadm.tar.gz`](https://oscillateos.org/sources/gfadm.tar.gz) on
oscillateos.org.

```sh
gfadm status                          # settings, lock and admin state
gfadm who alice                       # what applies to alice, and why
gfadm learn -t 1800 -o suggested.conf # watch real use, suggest group members
gfadm check && gfadm apply -n         # validate a policy file, dry run
gfadm apply                           # create groups, write settings, lock
gfadm log -f -a deny                  # follow refusals as a table
gfadm passwd                          # set the administrator password
gfadm admin                           # open an administrator session

gfpax set m /usr/bin/node             # OpenPaX: allow W^X for one JIT
gfpax ps                              # PaX flags of each running process
```

A policy file is plain `KEY=value` lines:

```sh
NET_OUT_GROUP=gidfence-noout
NET_OUT_MEMBERS="caddy"
EXEC_TRUST_MODE=1
EXEC_TRUST_GROUP=gidfence-untrusted
EXEC_TRUST_MEMBERS="guest"
USER_ISOLATION=yes
LOCK=yes
```

The full guide, including the OscillateOS Server and Workstation profiles, is at
[oscillateos.org/#gidfence](https://oscillateos.org/#gidfence).

## What it does not stop

GidFence is for ordinary users and service accounts. Know its limits:

- **Root.** The lock does not hold against root by itself. Root who can load
  a module can change anything. Add enforced module signatures
  (`CONFIG_MODULE_SIG_FORCE`), kernel lockdown and
  `kernel.kexec_load_disabled=1`, and set `kernel.yama.ptrace_scope` so other
  processes cannot attach to an administrator's shell.
- **Scripts.** Trusted execution judges program files and libraries.
  `python3 /tmp/x.py` runs a trusted `python3`, so it passes.
- **UDP reception.** `net_in_gid` does not cover a UDP socket that was never
  bound. For no network at all, use `net_none_gid`.
- **Socket lists.** `procnet_gid` closes `/proc/<pid>/net`; `ss` gets the same
  facts over netlink.
- **Log floods and secrets.** Exec records are not limited and go to the
  kernel log, so old ones can be pushed out: ship the log to another place.
  They hold program arguments, passwords on a command line included.

Things that may surprise: `net_none` and `net_in` also cover netlink, which
some programs use to list network interfaces, and the symlink rule refuses a
root-owned link to your own file.

## Where it comes from

The last public grsecurity release (3.1 for Linux 4.9.24, April 2017) served as
the reference for which protections are worth having. GidFence is a fresh
implementation written from its own specification, with its own design,
setting names and log format.

Every release is compared with the grsecurity sources (string literals,
non-trivial lines and 12-token runs) and shares no code fragments with them.
The same author read both, so this is an independent reimplementation, not a
formal clean-room process. Later, non-public grsecurity releases are not used.

| grsecurity 4.9.24 | GidFence |
|---|---|
| SOCKET_ALL / CLIENT / SERVER | `net_none` / `net_out` / `net_in` |
| TPE, TPE_INVERT, TPE_ALL | `exec_trust_mode`, `exec_trust_gid`, `exec_owner_dirs` |
| EXECLOG, AUDIT_GROUP, AUDIT_CHDIR | `exec_log`, `exec_log_gid`, `chdir_log` |
| SYMLINKOWN | `link_owner_gid` |
| PROC_USERGROUP, /proc/net restriction | `procnet_gid` (plus `hidepid=invisible` from userland) |
| PROC_USER process hiding | `user_isolation`, `user_isolation_gid` |
| CHROOT_* | `chroot_harden` |
| AUDIT_MOUNT, AUDIT_PTRACE, SIGNAL, FORKFAIL, TIME | `mount_log`, `ptrace_log`, `signal_log`, `forkfail_log`, `settime_log` |
| sysctl lock, gradm admin | `locked` plus the administrator password |
| LINK, FIFO, DMESG, KMEM, IO restrictions | mainline: `fs.protected_*`, `dmesg_restrict`, `STRICT_DEVMEM`, lockdown |

## What it is not

- **Not RBAC.** There are no roles, subjects or gradm policy language;
  GidFence is a set of group switches. (`gfadm learn` only suggests group
  members for those switches.)
- **Not RAP**, nor any other PaX control-flow feature. RAP is described by its
  owner as patented, and GidFence contains nothing like it.
- **Not memory protection.** That is OpenPaX's job: see
  [Use it with OpenPaX](#use-it-with-openpax).
- **Not an entropy source.** Since 5.18 the kernel RNG is a fixed BLAKE2s
  design with no pool to enlarge; GidFence adds no randomness of its own. Turn
  on `GCC_PLUGIN_LATENT_ENTROPY` for extra boot-time entropy.

GidFence is not affiliated with or endorsed by grsecurity, Open Source
Security, Inc., or the PaX Team. grsecurity and PaX are the work of their
respective authors.

## Testing

The series is tested under QEMU with a busybox initramfs that exercises every
setting, and a small static helper for the cases that need a real fault, a
failed fork or a ptrace. 0.0.3 passed all 128 checks on the release
configuration. They cover intended use; the three gaps closed in 0.0.3 do not
have checks of their own yet. An earlier run passed 123 checks on a kernel
built with `PROVE_LOCKING` and `DEBUG_ATOMIC_SLEEP`, with no lockdep, RCU or
sleep warnings. An earlier run of the first patch's 35 checks on 6.18 with RSBAC
and OpenPaX, RSBAC in soft mode, passed every one.

The spec is [docs/SPEC.md](docs/SPEC.md) and the QEMU suite is in
[tests](tests): `tests/run-qemu.sh BZIMAGE WORKDIR`.

## Credits

An independent review of GidFence 0.0.2 found the three gaps closed in
0.0.3 (groups shed in a user namespace, sends that skip `connect()`, and the
way out of chroot hardening) and most of what is listed under
[What it does not stop](#what-it-does-not-stop). Thank you.

## License

GPL-2.0-only, like the kernel it patches. The full text is in [LICENSE](LICENSE).

Author: Jeremy Anderson · [dcos.net](https://dcos.net/)
