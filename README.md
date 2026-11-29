# Linux Runtime Threat Detector

A lightweight Linux runtime security monitoring tool built
with eBPF, BCC, and Python.

The project explores how kernel-level events can be collected
and analyzed to identify potentially suspicious runtime activity.

## Project Status

Early development.

### Implemented

- Process execution monitoring using sys_enter_execve.
- Ptrace syscall monitoring using entry and exit tracepoints.
- Correlation of ptrace requests with return values.
- Outbound IPv4 TCP connection monitoring.
- Structured kernel events transferred through BCC perf buffers.
- Python event decoding and terminal output.

## Technology Stack

- Linux
- eBPF
- BCC
- Python
- C

## Project Structure

    linux-runtime-threat-detector/
    ├── docs/
    │   ├── ptrace-detection.md
    │   └── tcp-monitoring.md
    ├── src/
    │   ├── ebpf/
    │   │   ├── events.h
    │   │   ├── execve_probe.c
    │   │   ├── ptrace_probe.c
    │   │   └── tcp_probe.c
    │   ├── events.py
    │   └── main.py
    └── tests/
        └── demo/

## Running the Monitor

From the project directory:

    sudo python3 src/main.py

Press Ctrl+C to stop.

## Detection Capabilities

### Process Execution

Monitors sys_enter_execve.

Reports process ID, user ID, process name, CPU and
monotonic timestamp.

### Ptrace Activity

Monitors sys_enter_ptrace and sys_exit_ptrace.

Reports caller identity, target thread ID, ptrace request
and syscall result.

Both successful and failed operations are recorded.

### TCP Connection Attempts

Uses a kprobe attached to tcp_v4_connect.

Reports process identity, destination IPv4 address
and destination TCP port.

The current implementation supports IPv4 TCP connections.

## Limitations

- Detection signals do not automatically indicate malicious activity.
- Legitimate applications may generate the same events.
- Ptrace detection records syscall attempts and results.
- TCP monitoring observes connection attempts, not their final outcome.
- IPv6 and UDP are not currently supported.
- The initial implementation targets Linux x86-64.
- Administrative privileges are required in the tested setup.

## Learning Objectives

- Understand eBPF and Linux kernel instrumentation.
- Monitor Linux process and network activity.
- Transfer structured events from kernel to userspace.
- Build and test defensive runtime monitoring capabilities.

## Disclaimer

For educational and defensive security research on systems
you own or are authorized to monitor.
