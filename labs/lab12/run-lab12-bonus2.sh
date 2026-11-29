#!/usr/bin/env bash
# Lab 12 bonus follow-up.   sudo bash labs/lab12/run-lab12-bonus2.sh
# 1. Kata refuses --privileged (it tries to hot-plug every host device). Re-run the
#    escape as "privileged minus host devices": all caps, no seccomp/apparmor, which
#    is what containerd's privileged_without_host_devices=true gives Kata in a cluster.
# 2. Retry the runc host-disk mount with an explicit fs type (busybox autodetect failed).
#    No `ro`: a second mount of an already-mounted ext4 reuses the same superblock and
#    the kernel rejects a ro/rw mismatch. Nothing is written; we only read.
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
R="$(cd "$(dirname "$0")" && pwd)/results"
IMG=alpine:3.20; KATA="--runtime=io.containerd.kata.v2"; NET="--net none"
ALL="--cap-add=ALL --security-opt seccomp=unconfined --security-opt apparmor=unconfined"
ROOTDEV=$(findmnt -no SOURCE /)
exec > >(tee "$R/bonus2.txt") 2>&1
q() { grep -v 'cannot set cgroup manager'; }   # drop the harmless nerdctl warning

echo "== runc: mount host root disk $ROOTDEV from a --privileged container =="
nerdctl run --rm $NET --privileged $IMG sh -c \
  "mkdir -p /mnt/h && mount -t ext4 $ROOTDEV /mnt/h && echo hostname: \$(cat /mnt/h/etc/hostname) && ls /mnt/h/home && umount /mnt/h"
echo "exit $?"

echo; echo "== kata: all caps, no seccomp/apparmor (privileged minus host devices) =="
echo "CapEff:   $(timeout 180 nerdctl run --rm $NET $ALL $KATA $IMG grep ^CapEff /proc/1/status 2>&1 | q)"
echo "/dev:     $(timeout 180 nerdctl run --rm $NET $ALL $KATA $IMG ls /dev 2>&1 | q | wc -l)"
echo "disks:    $(timeout 180 nerdctl run --rm $NET $ALL $KATA $IMG sh -c 'awk "NR>2{print \$4}" /proc/partitions | tr "\n" " "' 2>&1 | q)"
echo "same on runc for comparison:"
echo "CapEff:   $(nerdctl run --rm $NET $ALL $IMG grep ^CapEff /proc/1/status)"
echo "/dev:     $(nerdctl run --rm $NET $ALL $IMG ls /dev | wc -l)"

echo; echo "== kata: try the host disk by device number (host $ROOTDEV is $(stat -c '%t:%T' $(readlink -f $ROOTDEV))) =="
MAJ=$((16#$(stat -c %t "$(readlink -f "$ROOTDEV")"))); MIN=$((16#$(stat -c %T "$(readlink -f "$ROOTDEV")")))
timeout 180 nerdctl run --rm $NET $ALL $KATA $IMG sh -c \
  "mknod /tmp/hostdisk b $MAJ $MIN && mkdir -p /mnt/h && mount -t ext4 -o ro /tmp/hostdisk /mnt/h && cat /mnt/h/etc/hostname" 2>&1 | q
echo "exit $?"
echo "-- what block device the guest does have, and whose root it is --"
timeout 180 nerdctl run --rm $NET $ALL $KATA $IMG sh -c \
  'B=$(awk "NR>2{print \$1\":\"\$2\":\"\$4; exit}" /proc/partitions); echo "first guest disk $B"; M=${B%%:*}; N=$(echo $B|cut -d: -f2); mknod /tmp/g b $M $N && mkdir -p /mnt/g && mount -o ro /tmp/g /mnt/g 2>&1 && ls /mnt/g | tr "\n" " "; echo; cat /mnt/g/etc/hostname 2>/dev/null || echo "(no /etc/hostname: this is the Kata guest image, not the host)"' 2>&1 | q

echo; echo "== bind-mount escape on kata, privileged minus host devices =="
echo original > /tmp/lab12-target; echo "before: $(cat /tmp/lab12-target)"
timeout 180 nerdctl run --rm $NET $ALL $KATA -v /tmp:/host_tmp $IMG \
  sh -c 'echo "OVERWRITTEN" > /host_tmp/lab12-target' 2>&1 | q
echo "exit ${PIPESTATUS[0]}"; echo "after:  $(cat /tmp/lab12-target)"
rm -f /tmp/lab12-target
chown -R "${SUDO_USER:-root}": "$R"
echo DONE
