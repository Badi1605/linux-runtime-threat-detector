# Linux Runtime Threat Detector

A Linux runtime monitoring tool built with eBPF, BCC and Python. It observes selected kernel-level activity and reports structured events in real time.

## Monitored activity

- **Process execution:** observes `execve` system calls.
- **Ptrace activity:** records ptrace requests and their return values.
- **Outbound TCP connections:** records IPv4 TCP connection attempts.

The monitor supports human-readable output and JSON Lines for downstream processing.

## Features

### Process execution

Uses the `sys_enter_execve` tracepoint.

Captured fields:
- Monotonic timestamp
- Process ID (PID)
- User ID (UID)
- Process name (`comm`)
- CPU identifier

### Ptrace activity

Uses `sys_enter_ptrace` and `sys_exit_ptrace` tracepoints. Entry and exit events are correlated so the monitor can report the syscall result.

Captured fields:
- Ptrace request and request code
- Target thread ID
- Return value
- Address and data arguments
- Process information

Recognized requests include `PTRACE_TRACEME`, `PTRACE_ATTACH`, `PTRACE_DETACH`, `PTRACE_CONT` and `PTRACE_SEIZE`. Unknown request codes are also reported.

### Outbound IPv4 TCP connections

Uses a kprobe attached to `tcp_v4_connect`.

Captured fields:
- Destination IPv4 address
- Destination TCP port
- Process ID and user ID
- Process name
- Monotonic timestamp

This records connection attempts, not proof that a connection was successfully established.

## Architecture

The eBPF probes collect kernel events and submit structured records through BCC perf buffers. The Python application decodes the records and prints them in the selected output format.

See [docs/architecture.md](docs/architecture.md) for the event flow and shared event structure.

## Requirements

- Linux with eBPF support
- BCC and its Python bindings
- Python 3
- Root privileges to load and attach the probes

## Installation and usage

Clone the repository:

```bash
git clone https://github.com/Badi1605/linux-runtime-threat-detector.git
cd linux-runtime-threat-detector
```

Start the monitor:

```bash
sudo python3 src/main.py
```

Use JSON Lines output:

```bash
sudo python3 src/main.py --json
```

Save JSON Lines to a file:

```bash
sudo python3 src/main.py --json > events.jsonl
```

In JSON mode, status messages are written to standard error, leaving standard output available for event records.

Stop the monitor with Ctrl+C.

## Example output

Human-readable:

```text
[EXEC] MONO=+2954.680s CPU=2 PID=8941 UID=1000 COMM=zsh
[PTRACE] MONO=+2954.681s CPU=2 PID=8941 UID=1000 COMM=ptrace_traceme REQUEST=PTRACE_TRACEME TARGET_TID=0 RET=0 ADDR=0x0 DATA=0x0
[TCP_CONNECT] MONO=+2954.814s CPU=2 PID=8945 UID=1000 COMM=python3 DESTINATION=127.0.0.1 PORT=38173
```

JSON Lines:

Each line is an independent JSON object. For example:

```json
{
  "schema_version": 1,
  "event_type": "TCP_CONNECT",
  "timestamp_monotonic_ns": 123456789,
  "timestamp_monotonic_seconds": 0.123456789,
  "cpu": 2,
  "pid": 4242,
  "uid": 1000,
  "comm": "python3",
  "destination_ipv4": "127.0.0.1",
  "destination_port": 443
}
```

The monitor also emits `EVENTS_LOST` records in JSON mode when a perf buffer reports dropped events.

## Testing

Run the Python unit tests:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

Run Python compilation checks:

```bash
python3 -m compileall -q src tests
```

Check patch whitespace:

```bash
git diff --check
```

## Demonstration programs

The `tests/demo/` directory contains programs that generate monitored activity:

| Program | Purpose |
|---|---|
| `ptrace_traceme.c` | Tests `PTRACE_TRACEME` |
| `ptrace_attach.c` | Tests attaching to and detaching from a child process |
| `ptrace_failure.c` | Tests a failed ptrace operation |
| `tcp_connect.py` | Generates a local TCP connection |
| `stress_test.py` | Generates multiple process executions and TCP connections |

Compile and run a C demonstration:

```bash
gcc -Wall -Wextra -O2 -o /tmp/ptrace_traceme tests/demo/ptrace_traceme.c
/tmp/ptrace_traceme
```

Run the TCP demonstration:

```bash
python3 tests/demo/tcp_connect.py
```

Run the stress workload:

```bash
python3 tests/demo/stress_test.py
```

In a previous test run, the monitor captured all 100 expected process execution events and all 100 expected TCP connection events, with zero reported lost events. This is a result from that test run, not a guarantee for every system or workload.

## Project structure

```text
linux-runtime-threat-detector/
├── docs/
│   ├── architecture.md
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
├── tests/
│   ├── demo/
│   │   ├── ptrace_attach.c
│   │   ├── ptrace_failure.c
│   │   ├── ptrace_traceme.c
│   │   ├── stress_test.py
│   │   └── tcp_connect.py
│   └── test_events.py
├── .gitignore
├── LICENSE
└── README.md
```

## Current limitations

- TCP monitoring currently covers IPv4 TCP connection attempts only.
- UDP and IPv6 monitoring are not implemented.
- The monitored events are telemetry, not proof of malicious activity.
- The project does not block processes, terminate connections or prevent system calls.
- The current implementation depends on kernel features and BCC support available on the host.

## Disclaimer

This project is intended for educational and defensive security research on systems you own or are authorized to monitor.
