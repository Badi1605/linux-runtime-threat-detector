#!/usr/bin/env python3

import sys
from pathlib import Path

from bcc import BPF
from events import decode_event


def handle_event(cpu, data, size):
    try:
        event = decode_event(data, size)
    except (ValueError, OSError) as error:
        print(f"[ERROR] Event decoding failed: {error}", flush=True)
        return

    timestamp = event.timestamp_ns / 1_000_000_000

    print(
        f"[{event.event_type}] "
        f"MONO=+{timestamp:.3f}s "
        f"CPU={cpu} "
        f"PID={event.pid} "
        f"UID={event.uid} "
        f"COMM={event.comm}",
        flush=True
    )


def main():
    source_file = (
        Path(__file__).resolve().parent
        / "ebpf"
        / "execve_probe.c"
    )

    print("[1] Loading eBPF program...", flush=True)

    try:
        b = BPF(
            src_file=str(source_file),
            cflags=[f"-I{source_file.parent}"]
        )

        print("[2] eBPF program loaded.", flush=True)

        b["events"].open_perf_buffer(handle_event)

        print("[3] Perf buffer listener started.", flush=True)
        print("[INFO] Monitoring process execution. Press Ctrl+C to stop.\n")

        while True:
            b.perf_buffer_poll()

    except KeyboardInterrupt:
        print("\n[INFO] Monitor stopped.")

    except Exception as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
