#!/usr/bin/env python3

import sys
from pathlib import Path
from bcc import BPF


def main():
    source_file = Path(__file__).resolve().parent / "ebpf" / "execve_probe.c"

    print("[1] Loading eBPF program...", flush=True)

    try:
        b = BPF(src_file=str(source_file))
    except Exception as error:
        print(f"[ERROR] Failed to load eBPF program: {error}", file=sys.stderr)
        return 1

    print("[2] Attached to syscalls:sys_enter_execve", flush=True)
    print("[3] Monitoring process execution. Press Ctrl+C to stop.\n", flush=True)

    try:
        b.trace_print()
    except KeyboardInterrupt:
        print("\n[INFO] Monitor stopped.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
