# Lab 12 — VM-Backed Container Isolation with Kata

Stack: Alpine 3.20 (linux/arm64, image index `sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`) using containerd 2.3.1 and nerdctl 2.3.1 with runc 1.4.2 and Kata 4.1.0 (Rust shim, QEMU/KVM). The container host is a dedicated Colima VM on an Apple M4 Pro, with four vCPUs, 6 GiB RAM and nested KVM. All measurements below use the `lab12` containerd namespace.

## Task 1

### Runtime setup

The official ARM64 archive was `kata-static-4.1.0-arm64.tar.zst` (SHA-256 `cf036de3d184dc080fe84dfbdbf06cd6811386224ff8c6aaee3b5d732722e58f`). I extracted its `/opt/kata` tree inside the VM and linked `/usr/local/bin/containerd-shim-kata-v2` to `/opt/kata/runtime-rs/bin/containerd-shim-kata-v2`. Passing the runtime name directly to nerdctl selects the shim. The following settings reproduce the working profile in this dedicated VM.

```bash
# As root inside the lab VM
cfg=/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-runtime-rs.toml
dir=/etc/kata-containers/runtime-rs
mkdir -p "$dir"
sed -e 's/^firmware = .*/firmware = ""/' \
    -e 's/^cpu_features = .*/cpu_features = ""/' \
    -e 's/^enable_debug = false/enable_debug = true/g' \
    -e 's/^reconnect_timeout_ms = .*/reconnect_timeout_ms = 30000/' \
    "$cfg" > "$dir/lab12-debug.toml"
ln -sf "$dir/lab12-debug.toml" "$dir/configuration.toml"
```

QEMU used direct kernel boot and the host CPU model. I removed the packaged `pmu=off` feature after QEMU rejected it on this host. The default CNI network hit a PCI hotplug error, so both runtimes use `--net none` for every comparison below. Kata debug logging was enabled during measurement.

### Which kernel handles a system call?

```console
$ uname -r
6.8.0-117-generic
$ ls -l /dev/kvm
crw-rw---- 1 root kvm 10, 232 Dec 18 22:13 /dev/kvm
$ sudo nerdctl --namespace lab12 run --rm --net none --runtime io.containerd.runc.v2 alpine:3.20 sh -ec 'uname -r; ls -1 /dev | wc -l; grep ^CapEff /proc/1/status'
6.8.0-117-generic
15
CapEff: 00000000a80425fb
```

The same command with `--runtime io.containerd.kata.v2` returned:

```text
6.18.35
14
CapEff: 00000000a80425fb
```

| Inside Alpine | runc | Kata |
|---|---|---|
| Kernel release (Linux host: `6.8.0-117-generic`) | `6.8.0-117-generic` | `6.18.35` |
| Entries in `/dev` | 15 | 14 |
| PID 1 effective capability mask | `00000000a80425fb` | `00000000a80425fb` |

With runc, the release string identifies the Linux host kernel handling the container's system calls. That reveals the kernel build family to a process in the container. A release string alone cannot establish its patch status because distributions backport fixes. With Kata, the same query identifies the guest kernel inside the sandbox.

## Task 2

### Startup, storage and idle memory

I pulled the image once and discarded one successful warm-up per runtime. I timed five serial `nerdctl run --rm … alpine:3.20 true` commands with Bash `time` and `TIMEFORMAT=%3R`. Each sample includes the CLI, network namespace setup, container creation, exit and removal.

```bash
# In a root Bash shell on the Linux host, with the image already present
for runtime in io.containerd.runc.v2 io.containerd.kata.v2; do
  run=(nerdctl --namespace lab12 run --net none --runtime "$runtime" --rm alpine:3.20)
  "${run[@]}" true
  TIMEFORMAT=%3R
  for i in 1 2 3 4 5; do time "${run[@]}" true; done
done
```

For storage I ran `dd if=/dev/zero of=/tmp/bench bs=1M count=512 conv=fsync` inside a running container and checked the file size was 536870912 bytes. Writing to a file exercises the container storage path and waits for the final flush. Sending the same bytes to `/dev/null` would skip that work. Throughput below is 512 MiB divided by the elapsed time reported by `dd`.

For idle memory I started one detached `sleep 600` container, waited three seconds, found its containerd shim by container ID and summed `Pss:` in `/proc/PID/smaps_rollup` for the shim and its descendants. PSS apportions shared pages between processes. This is a host-side estimate for one sandbox and its helpers, excluding the common containerd daemon, kernel allocations and unrelated page cache.

| Metric | runc | Kata |
|---|---:|---:|
| Five warm starts (s), in run order | 0.148, 0.157, 0.143, 0.166, 0.189 | 10.491, 11.033, 11.113, 11.053, 11.089 |
| Median (s) | 0.157 | 11.053 |
| 512 MiB write + fsync (s) | 0.553375 | 5.244295 |
| Write throughput (MiB/s) | 925.2 | 97.6 |
| Idle sandbox PSS (KiB) | 26616 | 237756 |

On this host the Kata command took 70.4× as long at the median. Nested KVM and Kata debug logging are part of that result. The idle sandbox used 206.2 MiB more PSS with Kata. QEMU alone accounted for 182.6 MiB, and the total also includes the shim, virtiofsd and the nerdctl helper. The I/O figures describe one sequential, zero-filled write per runtime.

### Where I would use each runtime

| Workload | Runtime | Reason |
|---|---|---|
| CI jobs that execute pull requests from external contributors | Kata | The separate guest kernel adds a boundary around untrusted build steps. |
| Short, frequent lint jobs on a trusted internal tree | runc | Container setup is on the critical path for every job. |
| Long-running Juice Shop deployment for a shared training cluster | Needs more information | Tenant trust, available RAM and whether each instance gets its own sandbox determine whether the extra isolation is worth the cost. |

For a service that stays up for days and serves traffic after readiness succeeds, startup contributes once per deployment. It has little impact on steady-state request latency. For a service that scales from zero on demand, the first request pays that cost directly.

## Bonus

### What the VM boundary covers

I repeated the device-count and PID 1 capability checks with privileged mode enabled and no host directory mounted.

| Privileged inspection | runc | Kata |
|---|---|---|
| Entries in `/dev` | 192 | Container creation failed |
| `CapEff` | `000001ffffffffff` | Unavailable |
| Command outcome | Exit 0 | Exit 1 during device setup |

The Kata shim reported `get host path failed` followed by `No such file or directory (os error 2)` while handling devices. Alpine never reached the inspection command. On runc the higher device count and wider capability mask apply against the shared Linux host kernel. With Kata the guest kernel handles the workload, and any host resources deliberately passed into the sandbox remain part of its access.

**Scope of the result.** The inspection did not exercise the host-file overwrite from the lab specification. A failed privileged launch does not establish that Kata would prevent a write to an explicitly shared, writable host directory.
