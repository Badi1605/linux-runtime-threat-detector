# Linux Runtime Threat Detector

A lightweight Linux runtime security monitoring tool built with
eBPF, BCC, and Python.

The project explores how kernel-level events can be collected and
analyzed to identify potentially suspicious runtime activity.

## Project Status

**Early development.**

The development environment has been prepared, and a basic eBPF
program has been successfully compiled, loaded, and attached to
a Linux tracepoint.

Detection features are not implemented yet.

## Planned Features

- Monitor process activity using Linux tracepoints.
- Detect `ptrace` system call activity.
- Monitor outbound IPv4 TCP connection attempts.
- Collect process and event metadata.
- Display structured security events in the terminal.
- Export events in JSON format.

## Technology Stack

- Linux
- eBPF
- BCC (BPF Compiler Collection)
- Python
- C

## Project Structure

```text
linux-runtime-threat-detector/
├── docs/
├── src/
│   └── ebpf/
└── tests/
    └── demo/
```

## Scope

The initial version focuses on observing security-relevant events.

It will not block processes, terminate connections, or modify
system behavior.

These events are indicators for further investigation, not proof
of malicious activity. Legitimate applications may generate the
same events.

The initial implementation targets Linux x86-64 and IPv4 TCP
connections.

## Learning Objectives

- Understand how eBPF programs interact with the Linux kernel.
- Learn how to collect kernel events using BCC.
- Understand Linux process and network activity.
- Build a small, reproducible runtime monitoring tool.

## Disclaimer

This project is intended for educational and defensive security
research on systems you own or are authorized to monitor.
