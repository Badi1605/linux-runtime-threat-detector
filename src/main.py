#!/usr/bin/env python3

import sys
from pathlib import Path

from bcc import BPF
from events import decode_event


PTRACE_REQUESTS = {
    0: "PTRACE_TRACEME",
    1: "PTRACE_PEEKTEXT",
    2: "PTRACE_PEEKDATA",
    3: "PTRACE_PEEKUSER",
    4: "PTRACE_POKETEXT",
    5: "PTRACE_POKEDATA",
    6: "PTRACE_POKEUSER",
    7: "PTRACE_CONT",
    8: "PTRACE_KILL",
    9: "PTRACE_SINGLESTEP",
    16: "PTRACE_ATTACH",
    17: "PTRACE_DETACH",
    24: "PTRACE_SYSCALL",
    0x4200: "PTRACE_SETOPTIONS",
    0x4201: "PTRACE_GETEVENTMSG",
    0x4202: "PTRACE_GETSIGINFO",
    0x4203: "PTRACE_SETSIGINFO",
    0x4204: "PTRACE_GETREGSET",
    0x4205: "PTRACE_SETREGSET",
    0x4206: "PTRACE_SEIZE",
    0x4207: "PTRACE_INTERRUPT",
    0x4208: "PTRACE_LISTEN",
}


def handle_event(cpu, data, size):
    try:
        event = decode_event(data, size)
    except (ValueError, OSError) as error:
        print(f"[ERROR] Event decoding failed: {error}", flush=True)
        return

    timestamp = event.timestamp_ns / 1_000_000_000

    if event.event_type == "PTRACE":
        request_name = PTRACE_REQUESTS.get(
            event.request,
            f"UNKNOWN(0x{event.request:x})"
        )

        print(
            f"[PTRACE] MONO=+{timestamp:.3f}s "
            f"CPU={cpu} "
            f"PID={event.pid} "
            f"UID={event.uid} "
            f"COMM={event.comm} "
            f"REQUEST={request_name} "
            f"TARGET_TID={event.target_tid} "
            f"RET={event.result} "
            f"ADDR=0x{event.addr:x} "
            f"DATA=0x{event.data:x}",
            flush=True
        )
        return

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
    project_dir = Path(__file__).resolve().parent.parent
    ebpf_dir = project_dir / "src" / "ebpf"

    exec_source = ebpf_dir / "execve_probe.c"
    ptrace_source = ebpf_dir / "ptrace_probe.c"

    try:
        print("[1] Loading execve probe...", flush=True)

        exec_bpf = BPF(
            src_file=str(exec_source),
            cflags=[f"-I{ebpf_dir}"]
        )

        print("[2] Loading ptrace probe...", flush=True)

        ptrace_bpf = BPF(
            src_file=str(ptrace_source),
            cflags=[f"-I{ebpf_dir}"]
        )

        print("[3] Opening perf buffers...", flush=True)

        exec_bpf["events"].open_perf_buffer(handle_event)
        ptrace_bpf["events"].open_perf_buffer(handle_event)

        print("[SUCCESS] Both probes are active.", flush=True)
        print("[INFO] Monitoring execve and ptrace activity.")
        print("[INFO] Press Ctrl+C to stop.\n")

        while True:
            exec_bpf.perf_buffer_poll(timeout=100)
            ptrace_bpf.perf_buffer_poll(timeout=0)

    except KeyboardInterrupt:
        print("\n[INFO] Monitor stopped.")

    except Exception as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
