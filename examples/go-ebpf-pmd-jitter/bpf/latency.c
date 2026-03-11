// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of bpfman
//
// Kernel stack packet latency (XDP -> TC): records per-flow timestamps at XDP
// and computes latency, min/max/avg, jitter (sum_sq for variance), and
// histogram when the same packet is seen at TC. Inspired by the eBPF design
// from prometheus/node_exporter#3555 (ebpf-pmd-jitter collector).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <linux/types.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define HIST_BUCKETS 8

/* Flow key for correlating XDP and TC: IPv4 5-tuple (13 bytes, padded). */
struct flow_key {
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u8  proto;
	__u8  pad[3];
};

/* Per-CPU latency stats: min/max/avg (sum/count), jitter (sum_sq for variance), histogram. */
struct latency_stats {
	__u64 count;
	__u64 sum_ns;
	__u64 sum_sq_ns; /* E[X^2]; userspace can compute variance and jitter (stddev). */
	__u64 min_ns;
	__u64 max_ns;
	__u64 hist[HIST_BUCKETS];
};

/* XDP stores timestamp per flow; TC looks up and computes latency. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct flow_key);
	__type(value, __u64);
	__uint(max_entries, 65536);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_ts_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct latency_stats);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} latency_stats_map SEC(".maps");

/* Histogram bucket boundaries (ns): 0, 1k, 10k, 100k, 1M, 10M, 100M, 1G, inf. */
static __always_inline __u32 hist_bucket(__u64 ns)
{
	if (ns < 1000ULL)          return 0;
	if (ns < 10000ULL)         return 1;
	if (ns < 100000ULL)        return 2;
	if (ns < 1000000ULL)       return 3;
	if (ns < 10000000ULL)      return 4;
	if (ns < 100000000ULL)     return 5;
	if (ns < 1000000000ULL)    return 6;
	return 7;
}

static __always_inline int parse_flow_key(void *data, void *data_end, struct flow_key *key)
{
	__u64 off;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;

	off = sizeof(*eth);
	struct iphdr *iph = (void *)data + off;
	if ((void *)(iph + 1) > data_end)
		return -1;
	__u8 ihl = iph->ihl;
	if (ihl < 5)
		return -1;
	off += (__u64)ihl * 4;
	if ((void *)data + off + 4 > data_end)
		return -1;

	key->saddr = iph->saddr;
	key->daddr = iph->daddr;
	key->proto = iph->protocol;
	key->sport = 0;
	key->dport = 0;

	if (iph->protocol == IPPROTO_TCP || iph->protocol == IPPROTO_UDP) {
		__u16 *ports = (__u16 *)((void *)data + off);
		key->sport = ports[0];
		key->dport = ports[1];
	}
	return 0;
}

SEC("xdp")
int xdp_record_ts(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	struct flow_key key;
	if (parse_flow_key(data, data_end, &key) != 0)
		return XDP_PASS;

	__u64 ts = bpf_ktime_get_ns();
	/* Overwrite if key exists (reordered packet); store current ts for correlation. */
	bpf_map_update_elem(&xdp_ts_map, &key, &ts, BPF_ANY);
	return XDP_PASS;
}

SEC("classifier/tc_latency_stats")
int tc_latency_stats(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct flow_key key;
	if (parse_flow_key(data, data_end, &key) != 0)
		return TC_ACT_OK;

	__u64 *pts = bpf_map_lookup_elem(&xdp_ts_map, &key);
	if (!pts)
		return TC_ACT_OK;

	__u64 now = bpf_ktime_get_ns();
	__u64 latency_ns = now - *pts;
	bpf_map_delete_elem(&xdp_ts_map, &key);

	__u32 zero = 0;
	struct latency_stats *rec = bpf_map_lookup_elem(&latency_stats_map, &zero);
	if (!rec)
		return TC_ACT_OK;

	if (rec->count == 0) {
		rec->min_ns = latency_ns;
		rec->max_ns = latency_ns;
	} else {
		if (latency_ns < rec->min_ns)
			rec->min_ns = latency_ns;
		if (latency_ns > rec->max_ns)
			rec->max_ns = latency_ns;
	}
	rec->count++;
	rec->sum_ns += latency_ns;
	rec->sum_sq_ns += latency_ns * latency_ns;
	__u32 b = hist_bucket(latency_ns);
	if (b < HIST_BUCKETS)
		rec->hist[b]++;

	return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual BSD/GPL";
