// Package cirunner is the spike for issue #38: it probes whether a CI runner can
// host the privileged test levels of the Test Plan (L1 BPF, L2 netns).
package cirunner

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target bpfel probe bpf/probe.c -- -I/usr/include/x86_64-linux-gnu
