// SPDX-License-Identifier: GPL-2.0
// Test-only translation unit. The fixture drops both direct entry points and
// their cgroup storage before loading. Keep the shipped parser, exceptions,
// reader protocol, reply tracking and observation code under comparison.
#include "../../engine.c"

static __always_inline int inherited_packet(struct __sk_buff *skb, __u8 direction)
{
    // An exception to classification does not waive subject policy. Like
    // the two-hook control, the two lookups have separate reader lifetimes.
    if (!guard_packet(skb, direction))
        return 0;
    return enforce_packet(skb, direction, bpf_skb_cgroup_id(skb));
}

SEC("cgroup_skb/egress")
int trial_egress(struct __sk_buff *skb)
{
    return inherited_packet(skb, DIR_EGRESS);
}

SEC("cgroup_skb/ingress")
int trial_ingress(struct __sk_buff *skb)
{
    return inherited_packet(skb, DIR_INGRESS);
}
