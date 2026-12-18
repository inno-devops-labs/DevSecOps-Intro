# Lab 12 Submission — VM-Backed Container Isolation with Kata

**Git identity:** `shnupel <ufamail.com2@gmail.com>`  
**Branch:** `feature/lab12`

I ran the lab on an Ubuntu 24.04 arm64 (with rosseta) VM (macos parallels desktop VM) with `/dev/kvm` exposed through nested virtualization (host kernel `6.8.0-40-generic`), using Kata Containers `4.1.0`, containerd `1.7.20`, `nerdctl 2.4.4`, and `runc 1.1.13`. The arm64 Kata installer linked the dragonball runtime-rs config; I used the QEMU runtime-rs config instead. Because the nested VM made the guest boot slow, I raised `reconnect_timeout_ms` to `60000` and `dial_timeout_ms` to `100`, and set `internetworking_model = "none"` because the lab commands do not need container networking and runtime-rs failed to hotplug a NIC on the arm64 `pci-bridge`.

## Task 1

Host kernel:

```text
$ uname -r
6.8.0-40-generic
```

Both runtimes, same Alpine image:

```text
$ sudo nerdctl run --rm alpine:3.20 uname -r
6.8.0-40-generic

$ sudo nerdctl run --rm --runtime=io.containerd.kata.v2 alpine:3.20 uname -r
6.18.35
```

The `runc` container matches the host kernel; the Kata container reports a different kernel. Device counts and capability masks:

| Runtime | `/dev` entries | `CapEff` |
|---|---:|---|
| `runc` | 15 | `00000000a80425fb` |
| Kata | 14 | `00000000a80425fb` |

Seeing `6.8.0-40-generic` tells an attacker that the container shares the host kernel and gives them the exact Ubuntu 24.04 kernel build to match against known kernel CVEs and escape techniques. They can combine that version with the exposed device set and capability mask to plan privilege escalation against the host. With Kata, `uname -r` returns `6.18.35`, a separate guest kernel: the host kernel release is hidden, and a kernel exploit compromises the disposable microVM instead of the host. The default capability mask is identical in both cases, so the isolation difference comes from the kernel boundary, not from the container's default capabilities.

## Task 2

### Startup time

I discarded one warm-up run per runtime, then timed five runs of `alpine:3.20 true`:

```text
== runc startup ==
0.27
0.24
0.23
0.25
0.24
== kata startup ==
12.47
13.08
20.08
14.38
18.10
```

| Runtime | Five startup times (s) | Median (s) |
|---|---|---:|
| `runc` | 0.27, 0.24, 0.23, 0.25, 0.24 | **0.24** |
| Kata | 12.47, 13.08, 20.08, 14.38, 18.10 | **14.38** |

Each timing includes `nerdctl` and containerd startup overhead, identically for both runtimes, so the comparison is fair while not measuring the runtime alone.

### I/O throughput

```text
== runc io ==
536870912 bytes (512.0MB) copied, 0.335074 seconds, 1.5GB/s
== kata io ==
536870912 bytes (512.0MB) copied, 10.227978 seconds, 50.1MB/s
```

The benchmark writes to a file instead of `/dev/null` because writes to `/dev/null` are discarded before reaching the storage stack; writing to `/tmp/bench` with `conv=fsync` crosses the container filesystem and storage path, which is where Kata's virtualized device adds overhead.

### Memory overhead

I started `alpine:3.20 sleep 120` detached for each runtime and measured with three methods: `/proc/meminfo` `MemAvailable` before and after starting the container (after `drop_caches`), `nerdctl stats --no-stream`, and `ps -eo pid,rss,comm` to sum the runtime processes.

| Measurement | `runc` | Kata |
|---|---:|---:|
| `MemAvailable` delta | 23,420 kB (~23 MiB) | 326,164 kB (~319 MiB) |
| `nerdctl stats` memory | 1.75 MiB | 1.45 MiB |
| Runtime process RSS | 13,952 kB (~13.6 MiB) | 360,524 kB (~352 MiB) |

For `runc`, the RSS sum is the `containerd-shim` (13,312 kB) plus the `sleep` process (640 kB). For Kata, it is `qemu-system-aarch64` (338,124 kB), `virtiofsd` (4,864 kB total), and the `containerd-shim` (17,536 kB). `nerdctl stats` under-reports Kata because its container cgroup only sees the workload inside the guest, not the QEMU process holding the microVM memory.

### Workload verdicts

| Workload | Verdict | Justification |
|---|---|---|
| Internal trusted microservice/API (for example Juice Shop behind the reverse proxy) | `runc` | The image is trusted and the service is long-lived, so VM startup and I/O overhead are not justified. |
| Multi-tenant CI runner executing untrusted pull-request code | Kata | Arbitrary code needs the VM kernel boundary, and the startup cost is paid once per job. |
| High-write database or cache on local NVMe | needs more information | The 512 MB `fsync` test shows Kata is about 30x slower, but the real impact depends on the storage backend and the workload's latency budget. |

The median startup difference is roughly 60x, so the startup numbers differ by well over an order of magnitude. That number does not matter for long-lived always-on services such as internal APIs or web backends, where a container starts once per deploy and then runs for hours or days; the cold start is amortized. It matters for serverless/FaaS, autoscaling bursts, and short-lived CI jobs, where startup is on the critical path.

## Bonus

With Kata 4.1.0 runtime-rs on arm64, `nerdctl --privileged` puts the host `/dev` list in the OCI spec; the Kata agent creates the six default devices first and then fails with `EEXIST` on the duplicate entries, and runtime-rs also rejects stale host device nodes such as `/dev/sr0`. I removed the stale nodes from the lab VM and ran the Kata privileged commands inside a private mount namespace whose `/dev` hides only those six default nodes from nerdctl's host-device scan; the agent still creates them inside the container, and the nerdctl flags are unchanged.

Privileged device counts and capability masks:

| Runtime | `/dev` entries (`--privileged`) | `CapEff` |
|---|---:|---|
| `runc` | 181 | `000001ffffffffff` |
| Kata | 180 | `000001ffffffffff` |

The only difference between the two privileged `/dev` listings was `core`, which was present under `runc`.

### `runc`

```text
$ echo original > /tmp/lab12-target
$ sudo nerdctl run --rm --privileged -v /tmp:/host_tmp alpine:3.20 \
    sh -c 'echo OVERWRITTEN > /host_tmp/lab12-target'
$ cat /tmp/lab12-target
OVERWRITTEN
```

The run exited with status 0 and the host file changed from `original` to `OVERWRITTEN`.

### Kata

```text
$ echo original > /tmp/lab12-target
$ sudo nerdctl run --rm --privileged --runtime=io.containerd.kata.v2 \
    -v /tmp:/host_tmp alpine:3.20 \
    sh -c 'echo OVERWRITTEN > /host_tmp/lab12-target'
$ cat /tmp/lab12-target
OVERWRITTEN
```

The run also exited with status 0 and the host file changed from `original` to `OVERWRITTEN`.

On `runc`, `--privileged` grants all capabilities (`000001ffffffffff`) and the host's devices to a process running directly on the host kernel, so the bind mount plus host device access lets the container overwrite a host file and gives it the privileges needed to mount host block devices or access host kernel interfaces. On Kata, the same `--privileged` flag gives the container all capabilities inside the guest kernel (`6.18.35`) and the device nodes exposed inside the guest, while the host kernel stays outside the microVM's capability domain. The host file still changed on Kata because `-v /tmp:/host_tmp` is an explicitly shared virtio-fs volume: writing through a mount the operator provided is a normal volume write, so the file-overwrite part of the escape partly worked on both runtimes. Without that explicit mount, the privileged container has no path to the host `/tmp` or host kernel from inside the microVM.

Kata does not protect data or devices that the operator explicitly bind-mounts or passes into the container, and it does not protect a container from a compromised host or hypervisor.
