#include "events.h"
#include <uapi/linux/in.h>

BPF_PERF_OUTPUT(events);

int trace_tcp_v4_connect(struct pt_regs *ctx)
{
    struct sockaddr_in addr = {};

    struct sockaddr_in *uaddr =
        (struct sockaddr_in *)PT_REGS_PARM2(ctx);

    int addr_len = (int)PT_REGS_PARM3(ctx);

    if (!uaddr || addr_len < sizeof(addr))
        return 0;

    if (bpf_probe_read_kernel(
            &addr,
            sizeof(addr),
            uaddr) != 0)
        return 0;

    /* AF_INET = 2 */
    if (addr.sin_family != 2)
        return 0;

    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.timestamp_ns = bpf_ktime_get_ns();
    event.event_type = EVENT_TCP_CONNECT;
    event.pid = pid_tgid >> 32;
    event.uid = (u32)uid_gid;

    bpf_get_current_comm(
        &event.comm,
        sizeof(event.comm)
    );

    /*
     * Keep the IPv4 address and port in their original
     * network-byte-order representation.
     * Python will convert them for display.
     */
    event.details.tcp.destination_ipv4 =
        addr.sin_addr.s_addr;

    event.details.tcp.destination_port =
        addr.sin_port;

    events.perf_submit(
        ctx,
        &event,
        sizeof(event)
    );

    return 0;
}
