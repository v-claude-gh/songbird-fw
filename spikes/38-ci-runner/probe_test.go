package cirunner

// Spike #38 — CI runner for privileged netns tests.
//
// TestProbes runs one probe per capability the Test Plan needs from the CI-bpf
// environment (Test Plan §5) and prints a report. Required probes fail the test;
// optional ones are only reported. Run as root:
//
//	go generate ./... && go test -c -o probe.test . && sudo ./probe.test -test.v
//
// The report is also written as Markdown to $SPIKE_REPORT_MD and as JSON to
// $SPIKE_REPORT_JSON when those are set.

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Counter slots, mirrored from bpf/probe.c.
const (
	cXDPPass uint32 = iota
	cXDPDrop
	cTCIngress
	cTCEgress
)

type status string

const (
	pass status = "PASS"
	fail status = "FAIL"
	info status = "INFO"
)

type result struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Status   status `json:"status"`
	Detail   string `json:"detail"`
	Millis   int64  `json:"ms"`
}

type probe struct {
	id, name string
	required bool
	run      func(e *env) (string, error)
}

// env carries state shared between probes (loaded objects, topology).
type env struct {
	objs     *probeObjects
	topology bool
}

func TestProbes(t *testing.T) {
	e := &env{}
	defer e.cleanup()

	probes := []probe{
		{"P01", "runner identity (kernel, distro, CPUs, memory)", false, probeIdentity},
		{"P02", "kernel >= 6.6 (ADR-0013 floor)", true, probeKernelFloor},
		{"P03", "kernel BTF at /sys/kernel/btf/vmlinux (CO-RE)", true, probeBTF},
		{"P04", "root with CAP_BPF, CAP_NET_ADMIN, CAP_SYS_ADMIN", true, probeCaps},
		{"P05", "bpffs mounted or mountable; pin and reopen a map", true, probeBPFFS},
		{"P06", "load programs (verifier) from bpf2go objects", true, probeLoad},
		{"P07", "XDP BPF_PROG_TEST_RUN verdicts (L1 BPF)", true, probeXDPTestRun},
		{"P08", "TC BPF_PROG_TEST_RUN (L1 BPF)", true, probeTCTestRun},
		{"P09", "netns + veth topology client-fw-server, routed ping (L2)", true, probeTopology},
		{"P10", "XDP native attach on veth, drops UDP/9 with real traffic", true, probeXDPNative},
		{"P11", "XDP generic (skb) attach", true, probeXDPGeneric},
		{"P12", "TCX attach ingress + egress with real traffic", true, probeTCX},
		{"P13", "802.1Q VLAN sub-interface across netns (R-001.2)", true, probeVLAN},
		{"P14", "pktgen available (L4 smoke)", false, probePktgen},
		{"P15", "/dev/kvm usable (option C: nested VM with pinned kernel)", false, probeKVM},
		{"P16", "kernel lockdown / unprivileged BPF settings", false, probeLockdown},
		{"P17", "kernel config: options the data plane and L2 tests rely on", false, probeKconfig},
		{"P18", "userspace tools in PATH (ip, bash, ping, modprobe)", false, probeTools},
	}

	var results []result
	for _, p := range probes {
		start := time.Now()
		// Progress goes to stderr unbuffered, so a hang shows which probe it is in.
		fmt.Fprintf(os.Stderr, "[spike] %s start: %s\n", p.id, p.name)
		detail, err := runSafe(p.run, e)
		fmt.Fprintf(os.Stderr, "[spike] %s done in %v (err=%v)\n", p.id, time.Since(start).Round(time.Millisecond), err)
		r := result{ID: p.id, Name: p.name, Required: p.required, Status: pass, Detail: detail, Millis: time.Since(start).Milliseconds()}
		switch {
		case err != nil:
			r.Status = fail
			r.Detail = strings.TrimSpace(detail + " " + err.Error())
		case !p.required:
			r.Status = info
		}
		results = append(results, r)
		if r.Status == fail && p.required {
			t.Errorf("%s %s: %s", p.id, p.name, r.Detail)
		}
	}

	md := renderMarkdown(results)
	t.Log("\n" + md)
	if path := os.Getenv("SPIKE_REPORT_MD"); path != "" {
		appendFile(t, path, md)
	}
	if path := os.Getenv("SPIKE_REPORT_JSON"); path != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Logf("write %s: %v", path, err)
		}
	}
}

func runSafe(f func(*env) (string, error), e *env) (detail string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return f(e)
}

func renderMarkdown(rs []result) string {
	var b strings.Builder
	title := os.Getenv("SPIKE_TITLE")
	if title == "" {
		title = "local run"
	}
	fmt.Fprintf(&b, "### Spike #38 — %s\n\n| ID | Probe | Req. | Result | Detail | ms |\n|---|---|---|---|---|---|\n", title)
	for _, r := range rs {
		req := "opt"
		if r.Required {
			req = "**req**"
		}
		d := strings.NewReplacer("|", "\\|", "\n", " ").Replace(r.Detail)
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d |\n", r.ID, r.Name, req, r.Status, d, r.Millis)
	}
	return b.String() + "\n"
}

func appendFile(t *testing.T, path, s string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Logf("open %s: %v", path, err)
		return
	}
	defer f.Close()
	_, _ = f.WriteString(s)
}

// ---------------------------------------------------------------- probes ---

func probeIdentity(*env) (string, error) {
	var u unix.Utsname
	_ = unix.Uname(&u)
	distro := "unknown"
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				distro = strings.Trim(v, `"`)
			}
		}
	}
	var si unix.Sysinfo_t
	_ = unix.Sysinfo(&si)
	virt := "?"
	if out, err := sh("systemd-detect-virt"); err == nil {
		virt = strings.TrimSpace(string(out))
	}
	return fmt.Sprintf("kernel %s; %s; %d CPUs; %d MiB RAM; virt=%s",
		unix.ByteSliceToString(u.Release[:]), distro, runtime.NumCPU(),
		uint64(si.Totalram)*uint64(si.Unit)>>20, virt), nil
}

func kernelVersion() (int, int, string) {
	var u unix.Utsname
	_ = unix.Uname(&u)
	rel := unix.ByteSliceToString(u.Release[:])
	parts := strings.SplitN(rel, ".", 3)
	maj, _ := strconv.Atoi(parts[0])
	min := 0
	if len(parts) > 1 {
		min, _ = strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	}
	return maj, min, rel
}

func probeKernelFloor(*env) (string, error) {
	maj, min, rel := kernelVersion()
	if maj > 6 || (maj == 6 && min >= 6) {
		return rel, nil
	}
	return rel, errors.New("below 6.6")
}

func probeBTF(*env) (string, error) {
	st, err := os.Stat("/sys/kernel/btf/vmlinux")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d KiB", st.Size()>>10), nil
}

func probeCaps(*env) (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("euid %d, run as root", os.Geteuid())
	}
	var hdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return "", err
	}
	eff := uint64(data[0].Effective) | uint64(data[1].Effective)<<32
	var missing []string
	for name, c := range map[string]uint{"CAP_BPF": unix.CAP_BPF, "CAP_NET_ADMIN": unix.CAP_NET_ADMIN, "CAP_SYS_ADMIN": unix.CAP_SYS_ADMIN, "CAP_PERFMON": unix.CAP_PERFMON} {
		if eff&(1<<c) == 0 {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("missing %v", missing)
	}
	return fmt.Sprintf("euid 0, CapEff=%#x", eff), nil
}

func probeBPFFS(*env) (string, error) {
	const dir = "/sys/fs/bpf"
	var st unix.Statfs_t
	note := "already mounted"
	if err := unix.Statfs(dir, &st); err != nil || st.Type != unix.BPF_FS_MAGIC {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		if err := unix.Mount("bpf", dir, "bpf", 0, ""); err != nil {
			return "", fmt.Errorf("mount bpffs: %w", err)
		}
		note = "mounted by probe"
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		return note, err
	}
	defer m.Close()
	pin := filepath.Join(dir, fmt.Sprintf("sb-spike-%d", os.Getpid()))
	if err := m.Pin(pin); err != nil {
		return note, fmt.Errorf("pin: %w", err)
	}
	defer os.Remove(pin)
	if err := m.Put(uint32(0), uint64(42)); err != nil {
		return note, err
	}
	m2, err := ebpf.LoadPinnedMap(pin, nil)
	if err != nil {
		return note, fmt.Errorf("reopen pinned: %w", err)
	}
	defer m2.Close()
	var v uint64
	if err := m2.Lookup(uint32(0), &v); err != nil || v != 42 {
		return note, fmt.Errorf("pinned value %d, err %v", v, err)
	}
	return note + "; pin+reopen ok", nil
}

func probeLoad(e *env) (string, error) {
	var objs probeObjects
	if err := loadProbeObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return "", fmt.Errorf("verifier: %+v", ve)
		}
		return "", err
	}
	e.objs = &objs
	return "xdp_udp9_drop, tc_count_ingress, tc_count_egress loaded", nil
}

// udpFrame builds Ethernet + IPv4 (IHL 5) + UDP + 4-byte payload.
func udpFrame(dport uint16) []byte {
	b := make([]byte, 14+20+8+4)
	copy(b[0:6], []byte{2, 0, 0, 0, 0, 2})
	copy(b[6:12], []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 20+8+4)
	ip[8] = 64
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:16], []byte{10, 0, 1, 2})
	copy(ip[16:20], []byte{10, 0, 2, 2})
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	udp := b[34:42]
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], 8+4)
	return b
}

func needObjs(e *env) error {
	if e.objs == nil {
		return errors.New("programs not loaded (P06 failed)")
	}
	return nil
}

func probeXDPTestRun(e *env) (string, error) {
	if err := needObjs(e); err != nil {
		return "", err
	}
	cases := []struct {
		dport uint16
		want  uint32
	}{{9, 1 /* XDP_DROP */}, {53, 2 /* XDP_PASS */}}
	for _, c := range cases {
		ret, err := e.objs.XdpUdp9Drop.Run(&ebpf.RunOptions{Data: udpFrame(c.dport), Repeat: 1})
		if err != nil {
			return "", fmt.Errorf("run: %w", err)
		}
		if ret != c.want {
			return "", fmt.Errorf("dport %d: verdict %d, want %d", c.dport, ret, c.want)
		}
	}
	// Throughput hint: many repeats in-kernel, as a fuzz loop would do.
	ret, dur, err := e.objs.XdpUdp9Drop.Benchmark(udpFrame(53), 1_000_000, nil)
	if err != nil {
		return "verdicts ok", fmt.Errorf("benchmark: %w", err)
	}
	return fmt.Sprintf("UDP/9 -> DROP, UDP/53 -> PASS; 1e6 repeats: %v/run (ret %d)", dur, ret), nil
}

func probeTCTestRun(e *env) (string, error) {
	if err := needObjs(e); err != nil {
		return "", err
	}
	ret, err := e.objs.TcCountIngress.Run(&ebpf.RunOptions{Data: udpFrame(53), Repeat: 1})
	if err != nil {
		return "", err
	}
	if ret != 0 { // TC_ACT_OK
		return "", fmt.Errorf("ret %d, want 0", ret)
	}
	return "TC_ACT_OK", nil
}

// ---------------------------------------------------------- L2 topology ---

const (
	nsCli = "sbspike-cli"
	nsFw  = "sbspike-fw"
	nsSrv = "sbspike-srv"
)

func sh(args ...string) (string, error) {
	// Every external command is bounded: a hung tool must fail one probe, not the job.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("timeout after 30s")
	}
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func nsx(ns string, args ...string) (string, error) {
	return sh(append([]string{"ip", "netns", "exec", ns}, args...)...)
}

func probeTopology(e *env) (string, error) {
	e.cleanupTopology()
	steps := [][]string{
		{"ip", "netns", "add", nsCli}, {"ip", "netns", "add", nsFw}, {"ip", "netns", "add", nsSrv},
		{"ip", "link", "add", "cli0", "netns", nsCli, "type", "veth", "peer", "name", "fw0", "netns", nsFw},
		{"ip", "link", "add", "srv0", "netns", nsSrv, "type", "veth", "peer", "name", "fw1", "netns", nsFw},
		{"ip", "-n", nsCli, "addr", "add", "10.0.1.2/24", "dev", "cli0"},
		{"ip", "-n", nsFw, "addr", "add", "10.0.1.1/24", "dev", "fw0"},
		{"ip", "-n", nsFw, "addr", "add", "10.0.2.1/24", "dev", "fw1"},
		{"ip", "-n", nsSrv, "addr", "add", "10.0.2.2/24", "dev", "srv0"},
	}
	for _, ns := range []string{nsCli, nsFw, nsSrv} {
		steps = append(steps, []string{"ip", "-n", ns, "link", "set", "lo", "up"})
	}
	for _, l := range [][2]string{{nsCli, "cli0"}, {nsFw, "fw0"}, {nsFw, "fw1"}, {nsSrv, "srv0"}} {
		steps = append(steps, []string{"ip", "-n", l[0], "link", "set", l[1], "up"})
	}
	steps = append(steps,
		[]string{"ip", "-n", nsCli, "route", "add", "default", "via", "10.0.1.1"},
		[]string{"ip", "-n", nsSrv, "route", "add", "default", "via", "10.0.2.1"},
		[]string{"ip", "netns", "exec", nsFw, "sysctl", "-qw", "net.ipv4.ip_forward=1"},
	)
	e.topology = true
	for _, s := range steps {
		if _, err := sh(s...); err != nil {
			return "", err
		}
	}
	if _, err := nsx(nsCli, "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.0.2.2"); err != nil {
		return "", err
	}
	return "3 netns, 2 veth pairs, forwarding via fw: ping ok", nil
}

// inNetns runs f with the calling OS thread switched into the named netns.
func inNetns(ns string, f func() error) error {
	errc := make(chan error, 1)
	go func() {
		// The thread is not unlocked on purpose: Go discards it on exit, so
		// no other goroutine ever runs in the foreign namespace.
		runtime.LockOSThread()
		fd, err := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		defer unix.Close(fd)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			errc <- err
			return
		}
		errc <- f()
	}()
	return <-errc
}

func ifindexIn(ns, name string) (int, error) {
	out, err := nsx(ns, "cat", "/sys/class/net/"+name+"/ifindex")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

func (e *env) resetCounters() {
	for i := uint32(0); i < 4; i++ {
		_ = e.objs.Counters.Put(i, uint64(0))
	}
}

func (e *env) counter(i uint32) uint64 {
	var v uint64
	_ = e.objs.Counters.Lookup(i, &v)
	return v
}

func sendUDP(dport int, n int) error {
	for i := 0; i < n; i++ {
		if _, err := nsx(nsCli, "bash", "-c", fmt.Sprintf("echo spike > /dev/udp/10.0.2.2/%d", dport)); err != nil {
			return err
		}
	}
	return nil
}

func attachXDP(e *env, iface string, flags link.XDPAttachFlags) (link.Link, error) {
	idx, err := ifindexIn(nsFw, iface)
	if err != nil {
		return nil, err
	}
	var l link.Link
	err = inNetns(nsFw, func() error {
		var err error
		l, err = link.AttachXDP(link.XDPOptions{Program: e.objs.XdpUdp9Drop, Interface: idx, Flags: flags})
		return err
	})
	return l, err
}

func xdpTraffic(e *env) (string, error) {
	e.resetCounters()
	if err := sendUDP(9, 5); err != nil {
		return "", err
	}
	if _, err := nsx(nsCli, "ping", "-c", "2", "-i", "0.2", "-W", "2", "10.0.2.2"); err != nil {
		return "", fmt.Errorf("ping through XDP_PASS: %w", err)
	}
	drop, passed := e.counter(cXDPDrop), e.counter(cXDPPass)
	if drop < 5 {
		return "", fmt.Errorf("drop counter %d, want >= 5", drop)
	}
	return fmt.Sprintf("drop=%d pass=%d, ping still forwarded", drop, passed), nil
}

func probeXDPNative(e *env) (string, error) {
	if err := needObjs(e); err != nil {
		return "", err
	}
	if !e.topology {
		return "", errors.New("no topology (P09 failed)")
	}
	l, err := attachXDP(e, "fw0", link.XDPDriverMode)
	if err != nil {
		return "", fmt.Errorf("attach drv mode: %w", err)
	}
	defer l.Close()
	return xdpTraffic(e)
}

func probeXDPGeneric(e *env) (string, error) {
	if err := needObjs(e); err != nil {
		return "", err
	}
	if !e.topology {
		return "", errors.New("no topology (P09 failed)")
	}
	l, err := attachXDP(e, "fw0", link.XDPGenericMode)
	if err != nil {
		return "", fmt.Errorf("attach skb mode: %w", err)
	}
	defer l.Close()
	return xdpTraffic(e)
}

func probeTCX(e *env) (string, error) {
	if err := needObjs(e); err != nil {
		return "", err
	}
	if !e.topology {
		return "", errors.New("no topology (P09 failed)")
	}
	in, err := ifindexIn(nsFw, "fw0")
	if err != nil {
		return "", err
	}
	out, err := ifindexIn(nsFw, "fw1")
	if err != nil {
		return "", err
	}
	var li, le link.Link
	err = inNetns(nsFw, func() error {
		var err error
		if li, err = link.AttachTCX(link.TCXOptions{Interface: in, Program: e.objs.TcCountIngress, Attach: ebpf.AttachTCXIngress}); err != nil {
			return fmt.Errorf("tcx ingress: %w", err)
		}
		if le, err = link.AttachTCX(link.TCXOptions{Interface: out, Program: e.objs.TcCountEgress, Attach: ebpf.AttachTCXEgress}); err != nil {
			return fmt.Errorf("tcx egress: %w", err)
		}
		return nil
	})
	if li != nil {
		defer li.Close()
	}
	if le != nil {
		defer le.Close()
	}
	if err != nil {
		return "", err
	}
	e.resetCounters()
	if _, err := nsx(nsCli, "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.0.2.2"); err != nil {
		return "", err
	}
	ci, ce := e.counter(cTCIngress), e.counter(cTCEgress)
	if ci < 3 || ce < 3 {
		return "", fmt.Errorf("ingress=%d egress=%d, want >= 3 each", ci, ce)
	}
	return fmt.Sprintf("fw0 ingress=%d, fw1 egress=%d", ci, ce), nil
}

func probeVLAN(e *env) (string, error) {
	if !e.topology {
		return "", errors.New("no topology (P09 failed)")
	}
	note := "8021q built in or loaded"
	if _, err := os.Stat("/sys/module/8021q"); err != nil {
		if _, err := sh("modprobe", "8021q"); err != nil {
			note = "modprobe 8021q failed, trying anyway"
		} else {
			note = "8021q loaded by modprobe"
		}
	}
	for _, s := range [][]string{
		{"ip", "-n", nsCli, "link", "add", "link", "cli0", "name", "cli0.100", "type", "vlan", "id", "100"},
		{"ip", "-n", nsFw, "link", "add", "link", "fw0", "name", "fw0.100", "type", "vlan", "id", "100"},
		{"ip", "-n", nsCli, "addr", "add", "10.0.100.2/24", "dev", "cli0.100"},
		{"ip", "-n", nsFw, "addr", "add", "10.0.100.1/24", "dev", "fw0.100"},
		{"ip", "-n", nsCli, "link", "set", "cli0.100", "up"},
		{"ip", "-n", nsFw, "link", "set", "fw0.100", "up"},
	} {
		if _, err := sh(s...); err != nil {
			return note, err
		}
	}
	if _, err := nsx(nsCli, "ping", "-c", "2", "-i", "0.2", "-W", "2", "10.0.100.1"); err != nil {
		return note, err
	}
	return note + "; VLAN 100 ping ok", nil
}

func probePktgen(*env) (string, error) {
	if _, err := os.Stat("/proc/net/pktgen"); err == nil {
		return "/proc/net/pktgen present", nil
	}
	if out, err := sh("modprobe", "pktgen"); err != nil {
		return "", fmt.Errorf("not available: %s", strings.TrimSpace(out))
	}
	if _, err := os.Stat("/proc/net/pktgen"); err != nil {
		return "", errors.New("modprobe ok but /proc/net/pktgen missing")
	}
	return "loaded by modprobe", nil
}

func probeKVM(*env) (string, error) {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	f.Close()
	return "/dev/kvm opened read-write", nil
}

func probeLockdown(*env) (string, error) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return "n/a"
		}
		return strings.TrimSpace(string(b))
	}
	return fmt.Sprintf("lockdown=%s; unprivileged_bpf_disabled=%s; bpf_jit_enable=%s",
		read("/sys/kernel/security/lockdown"),
		read("/proc/sys/kernel/unprivileged_bpf_disabled"),
		read("/proc/sys/net/core/bpf_jit_enable")), nil
}

func probeKconfig(*env) (string, error) {
	_, _, rel := kernelVersion()
	var r *bufio.Scanner
	src := "/proc/config.gz"
	if f, err := os.Open(src); err == nil {
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", err
		}
		r = bufio.NewScanner(gz)
	} else if f, err := os.Open("/boot/config-" + rel); err == nil {
		defer f.Close()
		src = "/boot/config-" + rel
		r = bufio.NewScanner(f)
	} else {
		return "", errors.New("no /proc/config.gz nor /boot/config-<release>")
	}
	want := []string{"BPF_SYSCALL", "BPF_JIT", "DEBUG_INFO_BTF", "NET_NS", "VETH", "VLAN_8021Q",
		"NET_SCH_INGRESS", "NET_CLS_BPF", "NET_PKTGEN", "BPF_LSM", "XDP_SOCKETS"}
	got := map[string]string{}
	for r.Scan() {
		l := r.Text()
		for _, w := range want {
			if v, ok := strings.CutPrefix(l, "CONFIG_"+w+"="); ok {
				got[w] = v
			}
		}
	}
	var parts []string
	for _, w := range want {
		v := got[w]
		if v == "" {
			v = "n"
		}
		parts = append(parts, w+"="+v)
	}
	return src + ": " + strings.Join(parts, " "), nil
}

func probeTools(*env) (string, error) {
	var found, missing []string
	for _, t := range []string{"ip", "bash", "ping", "modprobe", "sysctl"} {
		if p, err := exec.LookPath(t); err == nil {
			found = append(found, p)
		} else {
			missing = append(missing, t)
		}
	}
	d := "found " + strings.Join(found, " ")
	if len(missing) > 0 {
		return d, fmt.Errorf("missing %v", missing)
	}
	return d, nil
}

// --------------------------------------------------------------- cleanup ---

func (e *env) cleanupTopology() {
	for _, ns := range []string{nsCli, nsFw, nsSrv} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
	}
}

func (e *env) cleanup() {
	if e.topology {
		e.cleanupTopology()
	}
	if e.objs != nil {
		e.objs.Close()
	}
}
