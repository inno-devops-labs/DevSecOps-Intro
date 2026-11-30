# Lab 12 — Submission

The same Alpine image on `runc` and on Kata, what the second kernel costs, and an escape that works on
one and not the other.

## Setup

| | |
|---|---|
| Host | Ubuntu laptop, kernel `6.8.0-90-generic`, 16 vCPU, 15.6 GiB RAM, NVMe, `/dev/kvm` present |
| containerd | `1.7.25` (Docker's `containerd.io`) |
| nerdctl | `2.4.2` |
| Kata | **`4.1.0`** (the lab's pinned version), static build, **runtime-rs shim with the Dragonball VMM** (`default_vcpus = 1`, `default_memory = 2048`, `shared_fs = inline-virtio-fs`) |

Deviations from the lab text, and why:

- **No edit to `/etc/containerd/config.toml`.** This host's containerd belongs to Docker and has
  `disabled_plugins = ["cri"]`, so the CRI runtime block that `configure-containerd-kata.sh` adds would
  never be read. `nerdctl --runtime=io.containerd.kata.v2` resolves the shim by name from `PATH`, so a
  symlink `/usr/local/bin/containerd-shim-kata-v2 -> /opt/kata/runtime-rs/bin/containerd-shim-kata-v2`
  is all Kata needs. The config file was checksum-compared before and after: untouched.
- **The Kata archive was downloaded once and verified** against the SHA-256 GitHub publishes for the
  release asset (`3dc6b69c…0b08c96`), then unpacked as `install-kata-assets.sh` does, including the same
  `runtime-rs/configuration.toml -> configuration-dragonball.toml` link.
- **Every container runs with `--net none`**, on both runtimes. No CNI plugins are installed and no
  command in the lab needs a network.
- Everything was scripted: [`labs/lab12/run-lab12.sh`](../labs/lab12/run-lab12.sh),
  [`run-lab12-bonus2.sh`](../labs/lab12/run-lab12-bonus2.sh). They write raw output to
  `labs/lab12/results/`, which the course `.gitignore` excludes, so the figures below are copied from it. Kata's `forward signal child exited … failed to find
  container` errors in the log are teardown noise after the container has already exited; every
  measurement completed.

## Task 1 — Two runtimes, one image

```
$ uname -r                                                         # host
6.8.0-90-generic
$ nerdctl run --rm alpine:3.20 uname -r                             # runc
6.8.0-90-generic
$ nerdctl run --rm --runtime=io.containerd.kata.v2 alpine:3.20 uname -r
6.18.35
```

| | runc | Kata |
|---|---|---|
| Kernel | `6.8.0-90-generic` (= host) | `6.18.35` (guest) |
| `/dev` entries | 15 | 14 |
| `CapEff` of PID 1 | `00000000a80425fb` | `00000000a80425fb` |
| CPUs / memory seen | host's 16 / 15.6 GiB | 1 / 1.94 GiB (`MemTotal 2036680 kB`) |

The capability mask is identical. Both runtimes apply the same default OCI capability set, and the
difference lies elsewhere: under Kata that mask applies to a process running on another kernel.

**What `uname -r` tells an attacker.** On `runc`, `6.8.0-90-generic` is the exact Ubuntu build of the
kernel the whole machine runs on. Every container, every other tenant and the host's own daemons share
it. An attacker who lands in the container can look that string up against known local privilege
escalations (the Dirty Pipe class), and any kernel bug that works from inside a namespace is a host
compromise, because there is only one kernel. Under Kata the answer is `6.18.35`, a kernel that exists
only inside this one micro-VM. A kernel exploit now buys root over a throwaway guest with one vCPU and
2 GiB. To reach the host the attacker needs a second, much rarer bug in the VMM (Dragonball) or in KVM.
The string also no longer reveals anything about the host's patch level.

## Task 2 — What the isolation costs

### Startup

`nerdctl run --rm alpine:3.20 true`. One warm-up run discarded, then five timed runs (`/usr/bin/time
-f %e`, seconds).

| run | 1 | 2 | 3 | 4 | 5 | **median** |
|---|---|---|---|---|---|---|
| runc | 0.23 | 0.24 | 0.22 | 0.25 | 0.25 | **0.24 s** |
| Kata | 5.97 | 5.89 | 6.11 | 6.15 | 6.01 | **6.01 s** |

Kata is about 25× slower to start. These are wall-clock times for the whole `nerdctl run`, so they
include nerdctl and containerd overhead (snapshot preparation, task create/delete). That overhead is
the same for both runtimes, which keeps the comparison fair, but neither number is the runtime alone.
They are also slower than Reading 12's 2.1 s for Kata/QEMU. That table uses a server, while this is a
laptop running Dragonball's experimental guest kernel, which is why the advice is to measure.

### I/O

`dd if=/dev/zero of=/tmp/bench bs=1M count=512 conv=fsync`, three runs per runtime:

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| runc | 1.3 GB/s | 1.5 GB/s | 1.4 GB/s | **1.4 GB/s** |
| Kata | 68.4 MB/s | 82.5 MB/s | 68.1 MB/s | **68.4 MB/s** |

That is roughly 20× slower on Kata. The mount table explains it. On `runc`, `/` is the host's
`overlay` directly. On Kata, `/` is `kataShared` over **`virtiofs`**, so every write and the final
`fsync` leaves the guest kernel, crosses virtio to the host side and only then reaches the overlay.

The benchmark writes to a file because `/dev/null` discards data inside whichever kernel the process
runs on. That would measure a memory copy and never touch the storage path, which is exactly where a
VM-backed runtime differs from `runc`. `conv=fsync` makes sure the data actually crosses that path
before the clock stops.

### Memory

**Method:** start an idle `sleep 300` container, wait 5 s, then sum `VmRSS` and `Pss` (from
`/proc/<pid>/smaps_rollup`) of every host process that exists for that container. That means the shim
(found by the container ID on its command line) and its descendants.

| process | runc | Kata |
|---|---|---|
| `containerd-shim` | 12.9 MiB RSS | 175.8 MiB RSS (177 MiB PSS) |
| container process (`sleep`) | 0.8 MiB | — (runs inside the guest, counted in the shim) |
| **runtime overhead** | **≈ 14 MiB** | **≈ 176 MiB** |
| nerdctl log forwarder (same for both, excluded) | 28.8 MiB | 28.4 MiB |

Kata adds about **160 MiB per container**. With runtime-rs the Dragonball VMM runs *inside* the shim
process, so the shim's RSS includes the guest's kernel, agent and the guest RAM pages it has touched.
The VM is configured with 2048 MiB but touched only about 9% of it while idle. A busy workload grows
toward the configured size, so plan capacity on `default_memory`, not on this idle figure.

### Which runtime

| Workload | Verdict | Why |
|---|---|---|
| Self-hosted CI runner that builds pull requests from external forks | **Kata** | It runs arbitrary code from strangers by design, and jobs last minutes, so 6 s of startup and 160 MiB are noise against keeping a kernel exploit away from the runner host and its secrets. |
| Our own stateless API (Juice Shop behind the Lab 11 proxy, image built and signed in our pipeline) | **runc** | We control the code and the image, so the sandbox defends against nothing that our image controls don't already cover, while costing 160 MiB per replica and a 20× slower root filesystem. |
| PostgreSQL for a multi-tenant SaaS, one instance per customer | **Needs more information** | Tenant isolation argues for Kata, but we measured a 20× `fsync` penalty on a virtio-fs rootfs, and a database lives on `fsync`. The answer depends on whether its data volume would be a block device handed straight to the guest (much cheaper) and on what the latency budget is. |

**When the order of magnitude doesn't matter.** Startup is paid once per container, so it only matters
when containers are short-lived relative to the time it takes to start them. For long-running services
the extra ~6 s happens once per deployment or reschedule. Web servers, databases, queue consumers and
CI jobs that run for minutes are examples, and 6 s across days of uptime is a fraction of a percent,
smaller than the readiness probe's initial delay. It becomes decisive only for per-request or
per-invocation containers (FaaS, a sandbox started for each code snippet). That is the case Reading 12
points at Firecracker or gVisor for.

## Bonus — An escape that Kata stops

### `--privileged`, side by side

| | runc `--privileged` | Kata `--privileged` | Kata, all caps without host devices¹ |
|---|---|---|---|
| Starts? | yes | **no** (`failed to create shim task … get host path failed`) | yes |
| `/dev` entries | 259 | — | 14 |
| `CapEff` | `000001ffffffffff` | — | `000001ffffffffff` |
| Block devices visible | `nvme0n1`, `nvme0n1p1`, `nvme0n1p2` (the host disk) and 21 loops | — | `vda vda1 vda2` and `ram0–15` (the guest's own) |

¹ `--cap-add=ALL --security-opt seccomp=unconfined --security-opt apparmor=unconfined`: everything
`--privileged` grants except host devices. This is what a Kubernetes cluster gets with containerd's
`privileged_without_host_devices = true`, the usual setting for Kata.

Plain `--privileged` on Kata did not run at all. Kata tried to hot-plug *every* host device into the
VM and failed on one it could not resolve. So the lab's literal command produced no Kata run, and I
repeated the attack in the closest mode that does start.

### The runs

**runc**, the lab's command (privileged + `/tmp` bind mount):

```
before: original
exit 0
after:  OVERWRITTEN
```

**runc**, the escape that actually matters: mount the host's root disk.

```
$ nerdctl run --rm --privileged alpine:3.20 sh -c 'mount -t ext4 /dev/nvme0n1p2 /mnt/h; cat /mnt/h/etc/hostname; ls /mnt/h/home'
hostname: <redacted>
<redacted: home directory 1>
<redacted: home directory 2>
exit 0
```

That is the host's real filesystem, read from inside a container: other users' home directories,
`/etc/shadow`, SSH keys, and with write access, `/etc/cron.d`.

**Kata, `--privileged`** (identical command plus `--runtime=io.containerd.kata.v2`):

```
level=fatal msg="failed to create shim task: … get host path failed … No such file or directory"
exit 1
after:  original
```

**Kata, all caps without host devices.** Host disk by device number (`103:2` on the host):

```
$ mknod /tmp/hostdisk b 103 2 && mount -t ext4 -o ro /tmp/hostdisk /mnt/h
mount: mounting /tmp/hostdisk on /mnt/h failed: Permission denied
```

**Kata, all caps without host devices, `-v /tmp:/host_tmp`:**

```
before: original
exit 0
after:  OVERWRITTEN
```

### What happened

`--privileged` grants every capability, lifts seccomp and AppArmor, and exposes the devices of
**whichever kernel the container runs on**. Under `runc` that is the host kernel, so "every
capability" includes `CAP_SYS_ADMIN` over the host, and "every device" includes the host's NVMe disk.
Mounting `nvme0n1p2` is not an exploit, just the privilege used as designed. Under Kata the same mask
`000001ffffffffff` is granted by the *guest* kernel. The only disks that kernel has are the VM's own
(`vda`, `ram*`). The host NVMe is not attached to the VM, so major:minor `103:2` names nothing the
host owns. The `mknod`'d node could not even be opened, which is consistent with the device cgroup that
the Kata agent applies inside the guest.

**The escape partly worked on Kata.** The `/tmp` bind mount still overwrote the host file, because a
bind mount is a host directory that the runtime **deliberately shares into the VM** over virtio-fs.
The VM boundary stops privilege from reaching the host. It does not stop writes to something you
handed across that boundary on purpose.

**What Kata does not protect you from:** anything you share with the container. Bind mounts, volumes,
mounted secrets and network access go straight to the host or the cluster with the guest's root
privileges. On top of that, the VMM and KVM become your new attack surface instead of disappearing.
