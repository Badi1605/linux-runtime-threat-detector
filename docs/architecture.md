# Architecture

## Overview

The Linux Runtime Threat Detector uses three independent eBPF
probes and a Python userspace application.

## Event Flow

    Linux Kernel
         |
         +-- sys_enter_execve
         |
         +-- sys_enter_ptrace / sys_exit_ptrace
         |
         +-- tcp_v4_connect
                 |
                 v
          eBPF C Programs
                 |
                 v
             Perf Buffers
                 |
                 v
          Python Event Listener
                 |
                 +-- Binary Event Decoder
                 |
                 +-- Human-readable Output
                 |
                 +-- JSON Lines Output

## Event Structure

The shared event structure is 72 bytes.

It consists of:

- A 40-byte common event header.
- A 32-byte event-specific union.

The common header contains:

- Monotonic timestamp
- Event type
- Process ID
- User ID
- Reserved field
- Process name

The event-specific union contains either Ptrace details
or TCP connection details.

## Process Execution Probe

Source:

`src/ebpf/execve_probe.c`

Attachment:

`syscalls:sys_enter_execve`

Records process metadata when an execution syscall is entered.

## Ptrace Probe

Source:

`src/ebpf/ptrace_probe.c`

Attachments:

- `syscalls:sys_enter_ptrace`
- `syscalls:sys_exit_ptrace`

A BPF hash map temporarily stores request information.
The caller's PID/TGID value is used as the correlation key.

When the syscall exits, the probe retrieves the pending request,
records the return value and submits a complete event.

## TCP Probe

Source:

`src/ebpf/tcp_probe.c`

Attachment:

`tcp_v4_connect`

The probe reads the destination socket address, verifies
the IPv4 address family and extracts the destination IP
and TCP port.

The captured address and port are converted in Python
for readable output.

## Userspace Responsibilities

`src/main.py`:

- Loads the eBPF programs.
- Attaches the TCP kprobe.
- Opens perf buffers.
- Receives kernel events.
- Decodes events.
- Formats terminal output.
- Serializes JSON records.
- Reports perf-buffer losses.
- Handles shutdown and resource cleanup.

`src/events.py` defines the matching Python structures
and event decoder.

## Performance and Reliability

Perf buffers transfer structured events from kernel to
userspace.

BCC provides dropped-event callbacks so userspace can
report events lost when buffers cannot keep up.

The application explicitly releases its BPF program
references during shutdown.

## Scope

The current MVP focuses on process execution, ptrace
activity and outbound IPv4 TCP connection attempts.

It observes activity; it does not block processes,
terminate connections or prevent system calls.
