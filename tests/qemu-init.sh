#!/bin/sh
# gidfence QEMU acceptance test (docs/SPEC.md). Prints PASS/FAIL per check.
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
ip link set lo up
chown -R 0:0 /bin /srv /tmp /etc; chmod 1777 /tmp; chmod 755 /srv/trusted
cp /bin/busybox /srv/trusted/busybox; cp /bin/busybox /tmp/busybox
chmod 755 /tmp/busybox /srv/trusted/busybox
mkdir -p /home/u/bin; cp /bin/busybox /home/u/bin/busybox; chown -R 1000:1000 /home/u; chmod 755 /home/u/bin
S=/proc/sys/kernel/gidfence
pass=0; fail=0
check() { n=$1; want=$2; shift 2
    if "$@" >/dev/null 2>&1; then got=ok; else got=deny; fi
    if [ "$got" = "$want" ]; then echo "PASS $n"; pass=$((pass+1)); else echo "FAIL $n (want $want, got $got)"; fail=$((fail+1)); fi; }
as() { g=$1; shift; chpst -u u:$g "$@"; }
listen() { nc -l -p "$1" -e /bin/cat </dev/null >/dev/null 2>&1 & sleep 1; }
logged() { dmesg | grep -q "$1"; }

check all-off ok sh -c "[ \"\$(cat $S/net_none_gid $S/net_out_gid $S/net_in_gid $S/exec_trust_mode $S/exec_trust_gid $S/exec_log $S/exec_log_gid $S/link_owner_gid $S/chdir_log $S/procnet_gid $S/chroot_harden $S/locked | tr '\n' ' ')\" = '-1 -1 -1 0 -1 0 -1 -1 0 -1 0 0 ' ]"
listen 7001; check out-unset ok as gfclient sh -c 'echo x | nc -w 1 127.0.0.1 7001'
echo 1003 > $S/net_out_gid
listen 7002; check out-member deny as gfclient sh -c 'echo x | nc -w 1 127.0.0.1 7002'
listen 7003; check out-nonmember ok as u sh -c 'echo x | nc -w 1 127.0.0.1 7003'
check out-record ok logged 'action=deny op=connect reason=net-out-group family=2 pid=.* comm="nc" exe="/bin/busybox" uid=1000 euid=1000 gid=1003 egid=1003 ppid='
echo -1 > $S/net_out_gid
echo 1004 > $S/net_none_gid
check none-member deny as gfall sh -c 'echo x | nc -w 1 127.0.0.1 7003'
check none-record ok logged 'op=socket reason=net-none-group family=2'
echo -1 > $S/net_none_gid
echo 1002 > $S/net_in_gid
check in-member deny as gfserver sh -c 'timeout 2 nc -l -p 7010 </dev/null; [ $? -ne 1 ]'
check in-nonmember ok as u sh -c 'timeout 2 nc -l -p 7011 </dev/null; [ $? -ne 1 ]'
check in-record ok logged 'op=bind reason=net-in-group'
echo -1 > $S/net_in_gid

check trust-off ok as gftpe /tmp/busybox true
echo 1005 > $S/exec_trust_gid; echo 1 > $S/exec_trust_mode
check trust1-member-tmp deny as gftpe /tmp/busybox true
check trust1-member-trusted ok as gftpe /srv/trusted/busybox true
check trust1-member-home deny as gftpe /home/u/bin/busybox true
check trust1-nonmember-tmp ok as u /tmp/busybox true
check trust1-root-tmp ok /tmp/busybox true
check trust-record ok logged 'op=exec reason=dir-other-writable path="/tmp/busybox"'
check trust-record-home ok logged 'op=exec reason=dir-not-root path="/home/u/bin/busybox"'
echo 2 > $S/exec_trust_mode
check trust2-member-tmp ok as gftpe /tmp/busybox true
check trust2-nonmember-tmp deny as u /tmp/busybox true
check trust2-nonmember-trusted ok as u /srv/trusted/busybox true
echo 0 > $S/exec_trust_mode; echo 1 > $S/exec_owner_dirs
check owner-own-dir ok as u /home/u/bin/busybox true
check owner-tmp deny as u /tmp/busybox true
check owner-other-user-dir deny chpst -u v:v /home/u/bin/busybox true
check owner-record ok logged 'reason=dir-not-root-or-owner'
echo 0 > $S/exec_owner_dirs

echo 1007 > $S/exec_log_gid; echo 1 > $S/exec_log
as gfaudit /srv/trusted/busybox echo "two words" plain >/dev/null
as u /srv/trusted/busybox echo nonmember-run >/dev/null
check log-member ok logged 'action=exec path="/srv/trusted/busybox" argv="/srv/trusted/busybox echo two\\x20words plain"'
check log-nonmember-silent ok sh -c '! dmesg | grep -q nonmember-run'
echo 2 > $S/exec_log
as u /srv/trusted/busybox echo everyone-run >/dev/null
check log-everyone ok logged 'argv="/srv/trusted/busybox echo everyone-run"'
echo 0 > $S/exec_log

# --- symlink ownership (spec 5)
sleep 5   # fresh rate-limit window (10 denial records per 5 s)
echo rootdata > /srv/rootfile; chmod 644 /srv/rootfile
mkdir -p /home/u/pub; echo mine > /home/u/pub/own.txt; chown -R 1000:1000 /home/u/pub
chpst -u u:u ln -s /srv/rootfile /home/u/pub/tolink
chpst -u u:u ln -s /home/u/pub/own.txt /home/u/pub/ownlink
chpst -u u:u ln -s /srv /home/u/pub/dirlink
chpst -u u:u ln -s /home/u/pub/tolink /home/u/pub/chain
check link-unset ok as gflink cat /home/u/pub/tolink
echo 1006 > $S/link_owner_gid
check link-member-foreign deny as gflink cat /home/u/pub/tolink
check link-member-own ok as gflink cat /home/u/pub/ownlink
check link-member-dirlink deny as gflink cat /home/u/pub/dirlink/rootfile
check link-member-chain deny as gflink cat /home/u/pub/chain
check link-member-nolink ok as gflink cat /srv/rootfile
check link-nonmember ok as u cat /home/u/pub/tolink
check link-record ok logged 'op=open reason=link-owner-mismatch path="/srv/rootfile"'
echo -1 > $S/link_owner_gid

# --- chdir log (spec 6)
echo 1007 > $S/exec_log_gid; echo 1 > $S/exec_log; echo 1 > $S/chdir_log
as gfaudit sh -c 'cd /srv/trusted && true'
as u sh -c 'cd /home/u && true'
check chdir-member ok logged 'action=chdir path="/srv/trusted" pid='
check chdir-nonmember-silent ok sh -c '! dmesg | grep -q "action=chdir path=\"/home/u\""'
echo 0 > $S/chdir_log; echo 0 > $S/exec_log

# --- /proc/<pid>/net (spec 7)
sleep 5   # fresh rate-limit window (10 denial records per 5 s)
echo 1008 > $S/procnet_gid
check procnet-other deny as u cat /proc/net/dev
check procnet-self-path deny as u cat /proc/self/net/dev
check procnet-member ok as gfproc cat /proc/net/dev
check procnet-root ok cat /proc/net/dev
check procnet-status ok as u cat /proc/self/status
check procnet-record ok logged 'reason=procnet-group path="/proc/'
echo -1 > $S/procnet_gid

# --- user isolation of processes (spec 11)
check iso-default-off ok sh -c "[ \"\$(cat $S/user_isolation $S/user_isolation_gid | tr '\n' ' ')\" = '0 -1 ' ]"
check iso-off-sees-init ok as u test -e /proc/1/status
chpst -u v:v /srv/trusted/busybox sleep 60 & V=$!
sleep 1
echo 1 > $S/user_isolation
check iso-init-hidden deny as u test -e /proc/1
check iso-kthreadd-hidden deny as u test -e /proc/2
check iso-kthreads-unlisted ok sh -c "! chpst -u u:u ps -o comm | grep -q -e kthreadd -e kworker -e ksoftirqd"
check iso-init-open deny as u cat /proc/1/status
check iso-init-listing ok sh -c "! chpst -u u:u ls /proc | grep -qx 1"
check iso-other-user deny as u test -e /proc/$V
check iso-other-user-task deny as u ls /proc/1/task
check iso-own ok as u sh -c 'test -e /proc/$$/status && ls /proc | grep -qx $$'
check iso-self ok as u cat /proc/self/status
check iso-ps-own-only ok sh -c "[ -z \"\$(chpst -u u:u ps -o user,comm | grep -v -e '^USER' -e '^u ')\" ]"
check iso-ps-has-own ok sh -c "chpst -u u:u ps -o user,comm | grep -q '^u '"
check iso-root-sees ok sh -c "test -e /proc/$V && ps | grep -q init"
check iso-v-sees-own ok chpst -u v:v test -e /proc/$V
echo 1008 > $S/user_isolation_gid
check iso-gid-member ok as gfproc cat /proc/1/status
check iso-gid-member-kthreadd deny as gfproc cat /proc/2/status
check iso-gid-member-kworkers ok sh -c "! chpst -u u:gfproc ps -o comm | grep -q -e kthreadd -e kworker"
check iso-root-kthreads ok sh -c "test -e /proc/2/status && ps -o comm | grep -q kthreadd"
check iso-gid-nonmember deny as u cat /proc/1/status
echo -1 > $S/user_isolation_gid; echo 0 > $S/user_isolation
check iso-off-again ok as u test -e /proc/$V
kill $V

# --- chroot hardening (spec 8)
sleep 5   # fresh rate-limit window (10 denial records per 5 s)
mkdir -p /jail/bin /jail/proc /jail/mnt /jail/dev /jail/inner /jail/sdir
cp /bin/busybox /jail/bin/busybox; cp /bin/gftest /jail/bin/gftest; for a in sh mount mknod chmod kill sleep cat chroot dmesg true; do ln -s busybox /jail/bin/$a; done
mount -t proc proc /jail/proc
echo x > /jail/f
J="chroot /jail /bin/busybox"
check jail-off-mount ok $J mount -t tmpfs none /mnt
umount /jail/mnt 2>/dev/null
echo 1 > $S/chroot_harden
check jail-mount deny $J mount -t tmpfs none /mnt
check jail-mknod-chr deny $J mknod /dev/null2 c 1 3
check jail-mknod-fifo ok $J mknod /fifo p
check jail-chmod-suid deny $J chmod u+s /f
check jail-chmod-sgid-dir ok $J chmod g+s /sdir
check jail-chmod-plain ok $J chmod 600 /f
check jail-nested deny $J chroot /inner /bin/true
check jail-kill-outside deny $J kill -0 1
check jail-kill-own ok $J sh -c 'sleep 5 & kill $!'
check jail-cap-syslog deny $J dmesg
# attach mode (/proc/<pid>/mem); read mode also admits CAP_PERFMON holders
check jail-ptrace-outside deny $J sh -c 'true < /proc/1/mem'
check jail-ptrace-self ok $J sh -c 'true < /proc/self/mem'
mkdir -p /tmp/m; check outside-mount ok mount -t tmpfs none /tmp/m
check jail-records ok sh -c 'dmesg | grep -q "reason=chroot-mount" && dmesg | grep -q "reason=chroot-devnode" && dmesg | grep -q "reason=chroot-setid" && dmesg | grep -q "reason=chroot-nested" && dmesg | grep -q "reason=chroot-signal" && dmesg | grep -q "reason=chroot-capability cap=34" && dmesg | grep -q "reason=chroot-ptrace"'
# move_mount (new mount API) is a mount too
sleep 5   # fresh rate-limit window
check jail-move-mount deny chroot /jail /bin/gftest movemount /mnt
check jail-move-mount-record ok logged 'op=move_mount reason=chroot-mount'
echo 0 > $S/chroot_harden

# --- audit records (spec 9)
check audit-all-off ok sh -c "[ \"\$(cat $S/mount_log $S/ptrace_log $S/settime_log $S/signal_log $S/forkfail_log | tr '\n' ' ')\" = '0 0 0 0 0 ' ]"
mkdir -p /tmp/am
mount -t tmpfs gfquiet /tmp/am; umount /tmp/am
check mount-off-silent ok sh -c '! dmesg | grep -q gfquiet'
echo 1 > $S/mount_log
mount -t tmpfs gfsrc /tmp/am; mount -o remount,size=1m /tmp/am; umount /tmp/am
check mount-record ok logged 'action=mount kind=new path="/tmp/am" source="gfsrc" fstype="tmpfs" flags=0x'
check mount-remount-record ok logged 'action=mount kind=remount path="/tmp/am"'
check umount-record ok logged 'action=umount path="/tmp/am" flags=0x0 pid='
check move-mount-outside ok /bin/gftest movemount /tmp/am
check move-mount-record ok logged 'action=mount kind=move-mount path="/tmp/am"'
umount /tmp/am
echo 0 > $S/mount_log
echo 1 > $S/ptrace_log
/srv/trusted/busybox sleep 30 & P=$!
sleep 1   # let the child exec before its comm is read
true < /proc/$P/mem
cat /proc/$P/status > /dev/null
check ptrace-attach-record ok logged "action=ptrace kind=attach target_pid=$P target_comm=\"busybox\" target_uid=0"
check ptrace-read-silent ok sh -c "[ \$(dmesg | grep -c 'target_pid=$P ') = 1 ]"
kill $P
check ptrace-traceme ok /bin/gftest traceme
check ptrace-traceme-record ok logged 'action=ptrace kind=traceme tracer_pid=.* tracer_comm="gftest"'
echo 0 > $S/ptrace_log
echo 1 > $S/settime_log
date -s '2026-12-26 10:00:00' > /dev/null
check settime-record ok logged 'action=settime sec=1798'
echo 0 > $S/settime_log
echo 1 > $S/signal_log
/bin/gftest segv
check signal-fault-record ok logged 'action=signal sig=11 code=1 addr=0x0 pid=.* comm="gftest"'
sh -c 'kill -ABRT $$'
check signal-user-record ok logged 'action=signal sig=6 code=0 pid='
echo 0 > $S/signal_log
/bin/gftest segv
check signal-off-silent ok sh -c "[ \$(dmesg | grep -c 'action=signal sig=11') = 1 ]"
echo 1 > $S/forkfail_log
check forkfail-trigger ok as u /bin/gftest forkfail
check forkfail-record ok logged 'action=forkfail err=-11 pid=.* uid=1000'
echo 0 > $S/forkfail_log

# --- administration (spec 10)
A=/sys/kernel/security/gidfence/admin
mount -t securityfs none /sys/kernel/security 2>/dev/null
KEY=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
BAD=02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021
SALT=6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283
DIGEST=ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9
check admin-read-none ok grep -q '^verifier=none' $A
check admin-login-noverifier deny sh -c "echo login $KEY > $A"
check admin-verifier-short-salt deny sh -c "echo verifier 10000 00ff $DIGEST > $A"
check admin-verifier-few-iter deny sh -c "echo verifier 99 $SALT $DIGEST > $A"
check admin-nonroot-read deny as u cat $A
check admin-verifier ok sh -c "echo verifier 10000 $SALT $DIGEST > $A"
check admin-read-loaded ok grep -q "^verifier=loaded iterations=10000 salt=$SALT" $A
check admin-no-digest-shown ok sh -c "! grep -q $DIGEST $A"

check bad-value deny sh -c "echo 3 > $S/exec_log"
check below-minus-one deny sh -c "echo -2 > $S/net_out_gid"
check nonroot-write deny as u sh -c "echo 5 > $S/net_out_gid"
sleep 5   # fresh rate-limit window
echo 1 > $S/locked
check locked-write deny sh -c "echo 5 > $S/net_out_gid"
check locked-unlock deny sh -c "echo 0 > $S/locked"
check locked-record ok logged 'op=sysctl reason=config-locked setting=locked'
check still-locked ok sh -c "[ \$(cat $S/locked) = 1 ]"
check admin-verifier-locked deny sh -c "echo verifier 10000 $SALT $DIGEST > $A"
check admin-clear-locked deny sh -c "echo clear > $A"
check admin-wrong-key deny sh -c "echo login $BAD > $A"
check admin-wrong-record ok logged 'action=deny op=admin reason=admin-password'
check admin-session ok sh -c "echo login $KEY 60 > $A && echo 5 > $S/net_out_gid && grep -q '^admin=yes' $A"
check admin-session-wrote ok sh -c "[ \$(cat $S/net_out_gid) = 5 ]"
check admin-inherit ok sh -c "echo login $KEY > $A && sh -c 'echo 6 > $S/net_out_gid'"
check admin-not-outside deny sh -c "echo 7 > $S/net_out_gid"
check admin-logout-ends-children ok sh -c "echo login $KEY > $A; (sleep 2; echo 8 > $S/net_out_gid) & sleep 1; echo logout > $A; wait; [ \$(cat $S/net_out_gid) = 6 ]"
check admin-expiry ok sh -c "echo login $KEY 1 > $A; sleep 2; ! echo 9 > $S/net_out_gid"
check admin-unlock-relock ok sh -c "echo login $KEY > $A && echo 0 > $S/locked && echo 1 > $S/locked"
check admin-records ok sh -c 'dmesg | grep -q "action=admin event=verifier-loaded" && dmesg | grep -q "action=admin event=login seconds=60" && dmesg | grep -q "action=admin event=logout"'
check admin-nonroot-login deny as u sh -c "echo login $KEY > $A"
check kernel-clean ok sh -c '! dmesg | grep -qE "BUG:|WARNING:|possible circular|possible recursive|sleeping function|inconsistent lock"'
echo "--- records:"; dmesg | grep "gidfence:" | grep -E "action=(ptrace|mount|umount|signal|forkfail|settime|admin)|move_mount" | cut -c1-230 | tail -24
echo "RESULT pass=$pass fail=$fail"
poweroff -f
