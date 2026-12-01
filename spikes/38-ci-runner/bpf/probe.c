// SPDX-License-Identifier: GPL-2.0
// Spike #38: minimal programs to probe a CI runner's eBPF capabilities.
// Not product code. Dual GPL because the kernel requires it for some helpers.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Counter slots, mirrored in probe_test.go.
enum { C_XDP_PASS, C_XDP_DROP, C_TC_INGRESS, C_TC_EGRESS, C_MAX };

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, C_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline void bump(__u32 slot)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &slot);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// Drops IPv4/UDP to port 9 (discard), passes everything else.
SEC("xdp")
int xdp_udp9_drop(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip;
	struct udphdr *udp;

	if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
		goto pass;
	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > end || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
		goto pass;
	udp = (void *)(ip + 1);
	if ((void *)(udp + 1) > end)
		goto pass;
	if (udp->dest == bpf_htons(9)) {
		bump(C_XDP_DROP);
		return XDP_DROP;
	}
pass:
	bump(C_XDP_PASS);
	return XDP_PASS;
}

SEC("tc")
int tc_count_ingress(struct __sk_buff *skb)
{
	bump(C_TC_INGRESS);
	return TC_ACT_OK;
}

SEC("tc")
int tc_count_egress(struct __sk_buff *skb)
{
	bump(C_TC_EGRESS);
	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
