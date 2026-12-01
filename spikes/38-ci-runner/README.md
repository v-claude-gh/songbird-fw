# Spike #38 — CI runner for privileged netns tests

| | |
|---|---|
| **Issue** | #38 (Project Plan §11, decision 7; Test Plan §5 *CI-bpf*, §10 item 1) |
| **Question** | Where do the privileged test levels run: L1 BPF (`BPF_PROG_TEST_RUN`) and L2 (netns + veth)? |
| **Output** | Measured facts per option, then ADR-0019 + Test Plan/Project Plan updates. This directory and its workflow are deleted when the ADR is merged. |
| **Not product code** | No design decision of the data plane is taken here; the BPF programs are the smallest ones that exercise each capability. |

## Options under test

| | Option | How the spike runs it |
|---|---|---|
| **A** | GitHub-hosted `ubuntu-*`, tests run on the runner VM with `sudo` | workflow job `hosted` |
| **B** | Self-hosted on the Proxmox lab (Debian 13 VM) | by hand, see below (no self-hosted runner is registered for a spike) |
| **C** | GitHub-hosted, tests run in a nested QEMU/KVM guest with a pinned kernel | workflow job `nested`: `virtme-ng` with the Debian 13 kernel package (`vng/fetch-debian-kernel.sh`) and the Ubuntu mainline 6.6 build. A first attempt with `vimto` + `cilium/ci-kernels` hung at boot (see Results). |

D (hybrid: A or C per PR, Proxmox for nightly/bench on `main` only) is a combination of the above and needs no separate measurement.

## Probes

One Go test (`probe_test.go`) runs all probes and prints a Markdown table. **req** probes fail the run; *opt* probes are reported only.

| ID | Checks | Why (document) |
|---|---|---|
| P01 | Kernel, distro, CPUs, RAM, virtualisation | Context of every other result |
| P02 | Kernel ≥ 6.6 | ADR-0013 floor; `test/env` preflight (Test Plan §5) |
| P03 | `/sys/kernel/btf/vmlinux` | CO-RE (ADR-0016, bpf2go) |
| P04 | root with CAP_BPF / NET_ADMIN / SYS_ADMIN / PERFMON | L1 BPF and L2 need them |
| P05 | bpffs mountable, pin + reopen a map | Pinned maps and re-attach (exit criterion 5, suite S7) |
| P06 | Programs from bpf2go pass the verifier | Toolchain on the runner (clang, libbpf headers) |
| P07 | XDP `PROG_TEST_RUN` verdicts + 10⁶-repeat run | L1-CLASS/S3; cost of fuzz loops |
| P08 | TC `PROG_TEST_RUN` | L1 for the TC programs (NAT, M4) |
| P09 | client – fw – server in 3 netns, routed ping | L2 base, M2-05 helper |
| P10 | XDP **native** attach on veth, drops UDP/9 with real traffic | S5 |
| P11 | XDP **generic** attach | ADR-0013 fallback path |
| P12 | **TCX** ingress + egress attach with real traffic | ADR-0013 attach method; S6 |
| P13 | 802.1Q VLAN sub-interface across netns | R-001.2, S5 VLAN variant |
| P14 | pktgen | L4 smoke (S8) |
| P15 | `/dev/kvm` | Feasibility of option C |
| P16 | Lockdown, unprivileged BPF, JIT | Explains odd failures |
| P17 | Kernel config (VETH, VLAN_8021Q, NET_NS, BTF, PKTGEN, …) | Explains P09–P14 failures |
| P18 | `ip`, `bash`, `ping`, `modprobe` present | Inside a guest `/usr` may come from the kernel image |

## How to run

GitHub (options A and C): push a branch named `spike/38-…` that touches this directory, or start *spike-38-ci-runner* from the Actions tab. Each job writes its table in the run summary and uploads `report.json`. Note: a self-hosted runner is not used, so pushing from a fork is safe.

Locally or on the Proxmox VM (option B), as root on Debian 13:

```bash
sudo apt-get install -y golang clang llvm libbpf-dev iproute2 iputils-ping kmod
cd spikes/38-ci-runner
go generate ./... && CGO_ENABLED=0 go test -c -o probe.test .
sudo SPIKE_TITLE="option B, Proxmox Debian 13" SPIKE_REPORT_MD=report.md ./probe.test -test.v
```

(Debian 13's `golang` may be older than the `go` line in `go.mod`; Go then downloads the right toolchain, or use the upstream tarball.)

## Results

Fill in one row per run, then summarise the decision in ADR-0019.

| Run | Date | Env | Required probes | Notes |
|---|---|---|---|---|
| dev container (Claude Code cloud, not a candidate) | 2026-12-01 | kernel 6.18, Ubuntu 24.04, docker | 12/13 PASS; P13 VLAN FAIL | `CONFIG_VLAN_8021Q=n` and no modules (P17): shows why kernel control matters. XDP test-run ≈ 12 ns/packet. |
| A · ubuntu-latest ([run](https://github.com/v-claude-gh/songbird-fw/actions/runs/46712815237); 12/12 again in the 3 later runs) | 2026-12-01 | Ubuntu **26.04.1**, kernel **7.0.0-1020-azure**, 4 CPU, 16 GB, Azure | 12/12 PASS | VETH/8021Q/PKTGEN as modules, all load; `/dev/kvm` rw; XDP test-run ≈ 41 ns/packet |
| A · ubuntu-24.04 (same run) | 2026-12-01 | Ubuntu 24.04.5, kernel **7.0.0-1018-aws**, 4 CPU, 16 GB, AWS | 12/12 PASS | Same as above; XDP test-run ≈ 9 ns/packet. Kernel is neither the 6.6 floor nor Debian 13's 6.12, and moves with the image. |
| C · all kernels on ubuntu-latest (runs 46712815237, [46716086194](https://github.com/v-claude-gh/songbird-fw/actions/runs/46716086194)) | 2026-12-01 | Ubuntu 26.04, QEMU 10.2.1, KVM | — | Guest never returns: even `vimto exec -- sh -c uname` as runner user times out at 180 s (QEMU killed). Not our probes, not sudo. Suspect: vimto 0.4.0 vs QEMU 10.2 (documented as working with 8.1.3). |
| C · vimto, all kernels on ubuntu-24.04 ([run](https://github.com/v-claude-gh/songbird-fw/actions/runs/46717053397)) | 2026-12-01 | Ubuntu 24.04, QEMU 8.2.2, KVM | — | Same hang at the boot smoke test: QEMU version ruled out. vimto abandoned for virtme-ng. |
| C · virtme-ng, Debian 13 kernel 6.12.117, ubuntu-latest ([run](https://github.com/v-claude-gh/songbird-fw/actions/runs/46719477848)) | 2026-12-01 | QEMU 10.2, KVM, `microvm` machine | — | Guest console visible: kernel boots, stops at 0.35 s after `ACPI: Core revision` (ACPI/timer init on the `microvm` machine). Retried with `--disable-microvm`. |
| C · virtme-ng `--disable-microvm`, Debian 13 kernel 6.12.117, ubuntu-24.04 ([run](https://github.com/v-claude-gh/songbird-fw/actions/runs/46720918991)) | 2026-12-01 | QEMU 8.2.2, KVM, 2 vCPU, 2 GB guest | 12/12 PASS | Boot ≈ 5 s; probes in guest 5 s; job 85 s total. XDP test-run ≈ 9 ns/packet. veth, 8021q, pktgen loaded from the Debian modules. |
| C · same, Debian 13 kernel 6.12.117, ubuntu-latest (same run) | 2026-12-01 | QEMU 10.2.1, KVM | 12/12 PASS | Job 64 s total; probes in guest 9 s. Works with both QEMU versions. |
| C · same, Ubuntu mainline 6.6.0, ubuntu-24.04 (same run) | 2026-12-01 | QEMU 8.2.2, KVM | 12/12 PASS | ADR-0013 floor verified: TCX, XDP native/generic, VLAN all work on 6.6. Job 80 s total. |
| B · Proxmox Debian 13 | | | | |

## Questions the results must answer

1. Does A pass every required probe, and which kernel does it give us (and does it change between `ubuntu-24.04` and `ubuntu-latest`)?
2. Does C boot on a hosted runner (`/dev/kvm`), how long does it take, and do the ci-kernels have veth/VLAN/netns (P17) and the tools (P18)? If not, would our own kernel image (Debian 13 config) be needed?
3. Is B's result different from A/C in anything the 0.1 suites need, beyond kernel control and native XDP on passthrough NICs (which only the Bench environment needs)?

### Findings so far

- **A** passes every required probe, but on kernel 7.0 (`-aws` or `-azure`, depending on the machine drawn): neither the 6.6 floor nor the Debian 13 target, and it changes with the runner image.
- **C** passes every required probe on the **exact Debian 13 kernel** (6.12.117) and on **6.6**, on both runner images, for ~35–55 s more per job than A (QEMU/virtme-ng install, kernel download, ~5–10 s boot). The kernel is chosen by us and can be a matrix.
- **C needs QEMU's standard PC machine** (`vng --disable-microvm`): on the default `microvm` machine every guest kernel stopped right after `ACPI: Core revision`. vimto (which also hung) was not retried with that fix.
- P17 reports no kernel config inside the C guest (Debian keeps it in `/boot`, which the guest does not see): informational only.
- **B** not measured yet.
