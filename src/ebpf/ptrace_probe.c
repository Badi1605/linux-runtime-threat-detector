#include "events.h"

struct pending_ptrace_t {
    u64 timestamp_ns;
    u32 pid;
    u32 uid;
    u32 request;
    s32 target_tid;
    u64 addr;
    u64 data;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(pending_ptrace, u64, struct pending_ptrace_t);
BPF_PERF_OUTPUT(events);


TRACEPOINT_PROBE(syscalls, sys_enter_ptrace)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    struct pending_ptrace_t pending = {};

    pending.timestamp_ns = bpf_ktime_get_ns();
    pending.pid = id >> 32;
    pending.uid = (u32)uid_gid;

    pending.request = (u32)args->request;
    pending.target_tid = (s32)args->pid;
    pending.addr = (u64)args->addr;
    pending.data = (u64)args->data;

    bpf_get_current_comm(&pending.comm, sizeof(pending.comm));

    pending_ptrace.update(&id, &pending);

    return 0;
}


TRACEPOINT_PROBE(syscalls, sys_exit_ptrace)
{
    u64 id = bpf_get_current_pid_tgid();

    struct pending_ptrace_t *pending;
    pending = pending_ptrace.lookup(&id);

    if (!pending)
        return 0;

    struct event_t event = {};

    event.timestamp_ns = pending->timestamp_ns;
    event.event_type = EVENT_PTRACE;
    event.pid = pending->pid;
    event.uid = pending->uid;

    __builtin_memcpy(
        event.comm,
        pending->comm,
        sizeof(event.comm)
    );

    event.details.ptrace.request = pending->request;
    event.details.ptrace.target_tid = pending->target_tid;
    event.details.ptrace.result = (s64)args->ret;
    event.details.ptrace.addr = pending->addr;
    event.details.ptrace.data = pending->data;

    events.perf_submit(args, &event, sizeof(event));

    pending_ptrace.delete(&id);

    return 0;
}
