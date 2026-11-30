#!/usr/bin/env bash
# Lab 12 runner: installs nerdctl + Kata 4.1.0 (pre-downloaded, checksum-verified)
# and runs every measurement from labs/lab12.md, saving output to labs/lab12/results/.
#
#   sudo bash labs/lab12/run-lab12.sh
#
# Deliberately does NOT edit /etc/containerd/config.toml: that file belongs to
# Docker's containerd (CRI disabled), and nerdctl selects the Kata shim by name
# from PATH, so the CRI runtime block the lab's configure script adds is unused here.
set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
R="$REPO/labs/lab12/results"
DL="${DL:?set DL to the directory holding nerdctl.tgz, SHA256SUMS and kata.tar.zst}"
OWNER="${SUDO_USER:-root}"
ZSTD="$(command -v zstd)" || { echo "install zstd" >&2; exit 1; }
KATA_SHA="3dc6b69c4acb787b967b04b64599a20d02a8beb1a8eaab3084110df9d0b08c96"
IMG=alpine:3.20
KATA="--runtime=io.containerd.kata.v2"
# No CNI plugins are installed and none of the commands need a network, so every
# container (both runtimes, identically) runs with --net none.
NET="--net none"
mkdir -p "$R"
exec > >(tee "$R/run.log") 2>&1

step() { echo; echo "######## $* ########"; }

step "preflight"
ls -l /dev/kvm || exit 1
systemctl is-active containerd || exit 1
cp -a /etc/containerd/config.toml "$R/containerd-config.before.toml"

step "install nerdctl 2.4.2"
( cd "$DL" && grep ' nerdctl-2.4.2-linux-amd64.tar.gz$' SHA256SUMS \
    | sed 's/nerdctl-2.4.2-linux-amd64.tar.gz/nerdctl.tgz/' | sha256sum -c ) || exit 1
tar -xzf "$DL/nerdctl.tgz" -C /usr/local/bin nerdctl
nerdctl --version

step "install kata 4.1.0"
echo "$KATA_SHA  $DL/kata.tar.zst" | sha256sum -c || exit 1
if [ ! -d /opt/kata ]; then
  # archive contains only ./opt/kata (checked); extract just that path anyway
  "$ZSTD" -d -c "$DL/kata.tar.zst" | tar -xf - -C / ./opt/kata
fi
# same config link the lab's install-kata-assets.sh creates
mkdir -p /etc/kata-containers/runtime-rs
for src in \
  /opt/kata/share/defaults/kata-containers/runtime-rs/configuration-dragonball.toml \
  /opt/kata/share/defaults/kata-containers/configuration-dragonball.toml \
  /opt/kata/share/defaults/kata-containers/runtime-rs/configuration.toml; do
  [ -f "$src" ] && { ln -sf "$src" /etc/kata-containers/runtime-rs/configuration.toml; echo "config -> $src"; break; }
done
# Kata 4.x static build ships the Rust shim (runtime-rs); Dragonball VMM is built into it
ln -sf /opt/kata/runtime-rs/bin/containerd-shim-kata-v2 /usr/local/bin/containerd-shim-kata-v2
cat /opt/kata/VERSION | tee "$R/kata-version.txt"
/opt/kata/runtime-rs/bin/containerd-shim-kata-v2 --version 2>&1 | tee -a "$R/kata-version.txt" || true
grep -E '^\[hypervisor|^default_memory|^default_vcpus|^shared_fs' \
  "$(readlink -f /etc/kata-containers/runtime-rs/configuration.toml)" | tee -a "$R/kata-version.txt"
cmp -s /etc/containerd/config.toml "$R/containerd-config.before.toml" && echo "containerd config untouched"

step "pull image"
nerdctl pull -q $IMG

step "Task 1 - kernels"
uname -r | tee "$R/host-kernel.txt"
nerdctl run --rm $NET $IMG uname -r | tee "$R/runc-kernel.txt"
nerdctl run --rm $NET $KATA $IMG uname -r | tee "$R/kata-kernel.txt"

step "Task 1 - /dev counts and CapEff"
{
  echo "runc /dev entries: $(nerdctl run --rm $NET $IMG ls /dev | wc -l)"
  echo "kata /dev entries: $(nerdctl run --rm $NET $KATA $IMG ls /dev | wc -l)"
  echo "runc $(nerdctl run --rm $NET $IMG sh -c 'grep ^CapEff /proc/1/status')"
  echo "kata $(nerdctl run --rm $NET $KATA $IMG sh -c 'grep ^CapEff /proc/1/status')"
  echo "kata guest cpuinfo/mem: $(nerdctl run --rm $NET $KATA $IMG sh -c 'nproc; grep MemTotal /proc/meminfo' | tr '\n' ' ')"
} | tee "$R/task1-dev-caps.txt"

step "Task 2 - startup"
for rt in runc kata; do
  [ "$rt" = kata ] && FLAG="$KATA" || FLAG=""
  echo "== $rt startup =="
  nerdctl run --rm $NET $FLAG $IMG true >/dev/null 2>&1   # warm-up, discarded
  for i in 1 2 3 4 5; do
    /usr/bin/time -f '%e' nerdctl run --rm $NET $FLAG $IMG true 2>&1 | tail -1
  done
done | tee "$R/startup.txt"

step "Task 2 - io"
for rt in runc kata; do
  [ "$rt" = kata ] && FLAG="$KATA" || FLAG=""
  echo "== $rt io =="
  for i in 1 2 3; do
    nerdctl run --rm $NET $FLAG $IMG \
      sh -c 'dd if=/dev/zero of=/tmp/bench bs=1M count=512 conv=fsync 2>&1 | tail -1'
  done
done | tee "$R/io.txt"
# where /tmp lives inside each container (explains the numbers)
{ echo "runc: $(nerdctl run --rm $NET $IMG sh -c 'grep " / " /proc/mounts')";
  echo "kata: $(nerdctl run --rm $NET $KATA $IMG sh -c 'grep " / " /proc/mounts')"; } | tee -a "$R/io.txt"

step "Task 2 - memory"
# Method: start an idle container, then sum RSS and PSS of every host process that
# exists because of it: the shim, its descendants, and anything whose command line
# carries the container ID (the hypervisor / virtiofsd for Kata).
measure() {
  local rt=$1 flag=$2 name="lab12-mem-$1" cid shim pids p rss=0 pss=0
  nerdctl rm -f "$name" >/dev/null 2>&1
  nerdctl run -d --name "$name" $NET $flag $IMG sleep 300 >/dev/null
  sleep 5
  cid=$(nerdctl inspect -f '{{.ID}}' "$name")
  pids=$(ps -eo pid=,args= | grep -F "$cid" | grep -v grep | awk '{print $1}')
  for shim in $pids; do pids="$pids $(pgrep -P "$shim") $(pgrep -P "$(pgrep -P "$shim" | tr '\n' ',' | sed 's/,$//')" 2>/dev/null)"; done
  pids=$(echo $pids | tr ' ' '\n' | sort -un)
  echo "== $rt (container ${cid:0:12}) =="
  for p in $pids; do
    [ -r /proc/$p/status ] || continue
    local r s
    r=$(awk '/^VmRSS/{print $2}' /proc/$p/status); r=${r:-0}
    s=$(awk '/^Pss:/{print $2}' /proc/$p/smaps_rollup 2>/dev/null); s=${s:-0}
    printf '  pid %-8s %-28s RSS %7s kB  PSS %7s kB\n' "$p" "$(cat /proc/$p/comm)" "$r" "$s"
    rss=$((rss+r)); pss=$((pss+s))
  done
  echo "  TOTAL RSS $((rss/1024)) MiB   PSS $((pss/1024)) MiB"
  nerdctl rm -f "$name" >/dev/null
}
{ measure runc ""; measure kata "$KATA"; } | tee "$R/memory.txt"

step "Bonus - privileged containers"
{
  echo "runc privileged /dev entries: $(nerdctl run --rm $NET --privileged $IMG ls /dev | wc -l)"
  echo "runc privileged $(nerdctl run --rm $NET --privileged $IMG sh -c 'grep ^CapEff /proc/1/status')"
  echo "kata privileged /dev entries: $(timeout 180 nerdctl run --rm $NET --privileged $KATA $IMG ls /dev 2>&1 | wc -l)"
  echo "kata privileged $(timeout 180 nerdctl run --rm $NET --privileged $KATA $IMG sh -c 'grep ^CapEff /proc/1/status' 2>&1)"
} | tee "$R/bonus-priv.txt"

step "Bonus - escape via privileged + host bind mount"
{
  echo "== runc =="
  echo original > /tmp/lab12-target
  echo "before: $(cat /tmp/lab12-target)"
  nerdctl run --rm $NET --privileged -v /tmp:/host_tmp $IMG \
    sh -c 'echo "OVERWRITTEN" > /host_tmp/lab12-target'; echo "exit $?"
  echo "after:  $(cat /tmp/lab12-target)"

  echo "== kata (bind mount write) =="
  echo original > /tmp/lab12-target
  echo "before: $(cat /tmp/lab12-target)"
  timeout 180 nerdctl run --rm $NET --privileged $KATA -v /tmp:/host_tmp $IMG \
    sh -c 'echo "OVERWRITTEN" > /host_tmp/lab12-target' 2>&1; echo "exit $?"
  echo "after:  $(cat /tmp/lab12-target)"

  # The bind mount is *shared into* the VM on purpose, so it is not the real test of
  # the kernel boundary. The real escape from a privileged runc container is
  # mounting the host's root disk via /dev. Try that on both runtimes.
  ROOTDEV=$(findmnt -no SOURCE /)
  echo "== host root device: $ROOTDEV =="
  for rt in runc kata; do
    [ "$rt" = kata ] && FLAG="$KATA" || FLAG=""
    echo "-- $rt: mount $ROOTDEV and read host /etc/hostname --"
    timeout 180 nerdctl run --rm $NET --privileged $FLAG $IMG sh -c \
      "ls -l $ROOTDEV 2>&1; mkdir -p /mnt/h && mount -o ro $ROOTDEV /mnt/h 2>&1 && cat /mnt/h/etc/hostname" 2>&1
    echo "exit $?"
  done
  echo "host /etc/hostname: $(cat /etc/hostname)"
  echo "-- block devices each privileged container can see --"
  echo "runc: $(nerdctl run --rm $NET --privileged $IMG sh -c 'cat /proc/partitions | awk "NR>2{print \$4}" | tr "\n" " "')"
  echo "kata: $(timeout 180 nerdctl run --rm $NET --privileged $KATA $IMG sh -c 'cat /proc/partitions | awk "NR>2{print \$4}" | tr "\n" " "' 2>&1)"
} | tee "$R/escape.txt"
rm -f /tmp/lab12-target

step "post-check"
cmp -s /etc/containerd/config.toml "$R/containerd-config.before.toml" && echo "containerd config untouched"
nerdctl ps -a
rm -f "$R/containerd-config.before.toml"
chown -R "$OWNER": "$R"
echo; echo "DONE. Results in $R"
