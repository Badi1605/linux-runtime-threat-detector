# Linux Runtime Threat Detector

A lightweight Linux runtime security monitoring tool built with
eBPF, BCC, and Python.

The project explores how kernel-level events can be collected
and analyzed to identify potentially suspicious runtime activity.

## Project Status

Early development.

### Implemented

- Process execution monitoring using `sys_enter_execve`.
- Ptrace syscall monitoring using entry and exit tracepoints.
- Correlation of ptrace requests with their return values.
- Structured kernel events transferred through BCC perf buffers.
- Python event decoding and terminal output.

### Planned

- Outbound IPv4 TCP connection monitoring.
- JSON event export.
- Additional detection and testing improvements.

## Technology Stack

- Linux
- eBPF
- BCC (BPF Compiler Collection)
- Python
- C

## Project Structure

    linux-runtime-threat-detector/
    ├── docs/
    ├── src/
    │   ├── ebpf/
    │   │   ├── events.h
    │   │   ├── execve_probe.c
    │   │   └── ptrace_probe.c
    │   ├── events.py
    │   └── main.py
    └── tests/
        └── demo/

## Running the Monitor

Run from the project directory:

    sudo python3 src/main.py

Press Ctrl+C to stop monitoring.

## Current Detection Capabilities

### Process Execution

Monitors the `sys_enter_execve` tracepoint.

Reports:
- Process ID
- User ID
- Process name
- CPU
- Monotonic timestamp

The process name represents the caller at syscall entry.
It does not necessarily identify the executable being launched.

### Ptrace Activity

Monitors:
- `sys_enter_ptrace`
- `sys_exit_ptrace`

Correlates syscall entry and exit events by calling thread ID.

Reports:
- Calling process ID
- Target thread ID
- Ptrace request
- Return value
- Address and data arguments
- User ID and process name

Both successful and failed operations are recorded.

## Limitations

- Ptrace activity is a security-relevant signal, not proof
  of malicious behavior.
- Legitimate debuggers and diagnostic software use ptrace.
- The target argument identifies a thread ID, not necessarily
  an entire process.
- Process execution monitoring currently records syscall-entry
  information, not the complete executable path.
- The current implementation targets Linux x86-64.
- Administrative privileges are required in the tested setup.

## Learning Objectives

- Understand eBPF programs and kernel instrumentation.
- Monitor Linux process and system-call activity.
- Transfer structured events from kernel to userspace.
- Build and test defensive runtime monitoring capabilities.

## Disclaimer

This project is intended for educational and defensive security
research on systems you own or are authorized to monitor.
