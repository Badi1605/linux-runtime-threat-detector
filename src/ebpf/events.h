#ifndef RTD_EVENTS_H
#define RTD_EVENTS_H

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

enum event_type {
    EVENT_EXEC = 1,
    EVENT_PTRACE = 2,
    EVENT_TCP_CONNECT = 3,
};

struct event_t {
    u64 timestamp_ns;
    u32 event_type;
    u32 pid;
    u32 uid;
    u32 reserved;
    char comm[TASK_COMM_LEN];
};

#endif
