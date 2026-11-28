# Ptrace Detection

## Overview

The detector monitors Linux ptrace system calls using:

- syscalls:sys_enter_ptrace
- syscalls:sys_exit_ptrace

The entry handler records the calling process, target thread,
request type and syscall arguments.

The exit handler retrieves the pending request, captures the
return value and submits a complete event through a BCC perf buffer.

## Correlation

Pending requests are stored in a BPF hash map.

The key is the full value returned by
bpf_get_current_pid_tgid(), allowing different threads to be
correlated independently.

## Recorded Information

- Monotonic timestamp
- Calling process ID
- User ID
- Process name
- Ptrace request
- Target thread ID
- Return value
- Address argument
- Data argument

## Tested Operations

- PTRACE_TRACEME
- PTRACE_ATTACH
- PTRACE_DETACH
- Failed PTRACE_ATTACH against a nonexistent target

## Interpreting Results

A return value of zero indicates success for the tested
operations.

Negative kernel return values indicate failures.

For example, -ESRCH indicates that the requested target
does not exist.

## Limitations

Ptrace is used by legitimate debugging and diagnostic tools.
A ptrace event alone should not be classified as malicious.

This implementation records syscall activity; it does not
prevent or block ptrace operations.
