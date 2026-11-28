#ifndef RTD_EVENTS_H
#define RTD_EVENTS_H

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

enum event_type {
    EVENT_EXEC = 1,
    EVENT_PTRACE = 2,
    EVENT_TCP_CONNECT = 3,
};

struct ptrace_data_t {
    u32 request;
    s32 target_tid;
    s64 result;
    u64 addr;
    u64 data;
};

struct tcp_data_t {
    u32 destination_ipv4;
    u16 destination_port;
    u16 reserved;
};

struct event_t {
    u64 timestamp_ns;
    u32 event_type;
    u32 pid;
    u32 uid;
    u32 reserved;
    char comm[TASK_COMM_LEN];

    union {
        struct ptrace_data_t ptrace;
        struct tcp_data_t tcp;
    } details;
};

#endif
