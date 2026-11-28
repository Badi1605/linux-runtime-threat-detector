#include "events.h"

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.timestamp_ns = bpf_ktime_get_ns();
    event.event_type = EVENT_EXEC;
    event.pid = pid_tgid >> 32;
    event.uid = (u32)uid_gid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
