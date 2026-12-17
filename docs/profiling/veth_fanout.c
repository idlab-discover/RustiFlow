// Optional generator for veth_throughput.py. Compile once for TC and once
// for the loader inside the runner's private network namespace.
struct targets {
    unsigned forward, reverse;
};

#ifdef __BPF__
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

const volatile struct targets links;

SEC("classifier")
int fanout(struct __sk_buff *skb) {
    // All fixtures are untagged, with 20- or 40-byte IP headers and two
    // ports. Jumbo frames can have only the Ethernet header in linear data.
    if (bpf_skb_pull_data(skb, 58))
        return TC_ACT_SHOT;

    for (int i = 0; i < FANOUT; ++i) {
        // clone_redirect invalidates packet pointers. Reload and recheck.
        unsigned char *p = (void *)(long)skb->data;
        if ((void *)(p + 58) > (void *)(long)skb->data_end)
            return TC_ACT_SHOT;
        unsigned out = p[11] == 1 ? links.forward : links.reverse;
        __u16 *ports = (void *)(p + (p[12] == 8 ? 34 : 54));
        if (i) {
            // The smaller port starts 10,000 below the larger one. Move
            // them towards each other to preserve the checksum and the
            // unique sum of the seed pair, also on the reverse path.
            __u16 a = bpf_ntohs(ports[0]);
            __u16 b = bpf_ntohs(ports[1]);
            int step = a < b ? 1 : -1;
            ports[0] = bpf_htons(a + step);
            ports[1] = bpf_htons(b - step);
        }
        if (i == FANOUT - 1)
            return bpf_redirect(out, 0);
        if (bpf_clone_redirect(skb, out, 0))
            return TC_ACT_SHOT;
    }
    return TC_ACT_SHOT;
}
char LICENSE[] SEC("license") = "GPL";

#else
#include <bpf/libbpf.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    struct targets route = {
        .forward = if_nametoindex("send0"),
        .reverse = if_nametoindex(!strcmp(argv[1], "both") ? "cap0" : "send0"),
    };
    struct bpf_tc_hook hook = {
        .sz = sizeof(hook), .ifindex = (int)if_nametoindex("gen0"), .attach_point = BPF_TC_EGRESS,
    };
    if (!hook.ifindex || !route.forward || !route.reverse || bpf_tc_hook_create(&hook))
        return 1;
    struct bpf_object *obj = bpf_object__open_file("/bench/fanout.o", NULL);
    if (!obj)
        return 1;
    struct bpf_map *routes = bpf_object__find_map_by_name(obj, ".rodata");
    struct bpf_program *program = bpf_object__find_program_by_name(obj, "fanout");
    if (!routes || !program || bpf_map__set_initial_value(routes, &route, sizeof(route)) ||
        bpf_object__load(obj)) {
        bpf_object__close(obj);
        return 1;
    }
    struct bpf_tc_opts opts = {
        .sz = sizeof(opts), .prog_fd = bpf_program__fd(program), .handle = 1, .priority = 1,
    };
    int rc = bpf_tc_attach(&hook, &opts);
    if (rc)
        fprintf(stderr, "Cannot attach veth generator: %s\n", strerror(-rc));
    bpf_object__close(obj);
    return rc != 0;
}
#endif
