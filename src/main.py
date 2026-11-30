#!/usr/bin/env python3

import argparse
import gc
import json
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


def event_to_dict(event, cpu):
    timestamp = event.timestamp_ns / 1_000_000_000

    payload = {
        "schema_version": 1,
        "event_type": event.event_type,
        "timestamp_monotonic_ns": event.timestamp_ns,
        "timestamp_monotonic_seconds": round(timestamp, 9),
        "cpu": cpu,
        "pid": event.pid,
        "uid": event.uid,
        "comm": event.comm,
    }

    if event.event_type == "PTRACE":
        payload.update({
            "request_code": event.request,
            "request": PTRACE_REQUESTS.get(
                event.request,
                f"UNKNOWN(0x{event.request:x})"
            ),
            "target_tid": event.target_tid,
            "return_value": event.result,
            "address": event.addr,
            "data": event.data,
        })

    elif event.event_type == "TCP_CONNECT":
        payload.update({
            "destination_ipv4": event.destination_ipv4,
            "destination_port": event.destination_port,
        })

    return payload


def format_human_event(event, cpu):
    timestamp = event.timestamp_ns / 1_000_000_000

    if event.event_type == "PTRACE":
        request_name = PTRACE_REQUESTS.get(
            event.request,
            f"UNKNOWN(0x{event.request:x})"
        )

        return (
            f"[PTRACE] MONO=+{timestamp:.3f}s "
            f"CPU={cpu} "
            f"PID={event.pid} "
            f"UID={event.uid} "
            f"COMM={event.comm} "
            f"REQUEST={request_name} "
            f"TARGET_TID={event.target_tid} "
            f"RET={event.result} "
            f"ADDR=0x{event.addr:x} "
            f"DATA=0x{event.data:x}"
        )

    if event.event_type == "TCP_CONNECT":
        return (
            f"[TCP_CONNECT] MONO=+{timestamp:.3f}s "
            f"CPU={cpu} "
            f"PID={event.pid} "
            f"UID={event.uid} "
            f"COMM={event.comm} "
            f"DESTINATION={event.destination_ipv4} "
            f"PORT={event.destination_port}"
        )

    return (
        f"[{event.event_type}] "
        f"MONO=+{timestamp:.3f}s "
        f"CPU={cpu} "
        f"PID={event.pid} "
        f"UID={event.uid} "
        f"COMM={event.comm}"
    )


def make_event_handler(json_output):
    def handle_event(cpu, data, size):
        try:
            event = decode_event(data, size)
        except (ValueError, OSError) as error:
            print(
                f"[ERROR] Event decoding failed: {error}",
                file=sys.stderr,
                flush=True
            )
            return

        if json_output:
            print(
                json.dumps(
                    event_to_dict(event, cpu),
                    separators=(",", ":"),
                    allow_nan=False
                ),
                flush=True
            )
        else:
            print(format_human_event(event, cpu), flush=True)

    return handle_event


def make_lost_handler(source, json_output):
    def handle_lost(lost):
        if lost <= 0:
            return

        if json_output:
            record = {
                "schema_version": 1,
                "event_type": "EVENTS_LOST",
                "source": source,
                "dropped_count": lost,
            }

            print(
                json.dumps(record, separators=(",", ":")),
                flush=True
            )
        else:
            print(
                f"[WARNING] EVENTS_LOST "
                f"SOURCE={source} COUNT={lost}",
                file=sys.stderr,
                flush=True
            )

    return handle_lost


def main():
    parser = argparse.ArgumentParser(
        description="Linux Runtime Threat Detector"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output events as JSON Lines"
    )

    args = parser.parse_args()

    # JSON mode reserves stdout for JSON records only.
    log_stream = sys.stderr if args.json else sys.stdout

    def log(message):
        print(message, file=log_stream, flush=True)

    project_dir = Path(__file__).resolve().parent.parent
    ebpf_dir = project_dir / "src" / "ebpf"

    sources = {
        "execve": ebpf_dir / "execve_probe.c",
        "ptrace": ebpf_dir / "ptrace_probe.c",
        "tcp": ebpf_dir / "tcp_probe.c",
    }

    # Keep references to successfully loaded programs so that
    # partially completed startup can also be cleaned up.
    programs = {}
    exit_code = 0

    handle_event = make_event_handler(args.json)

    try:
        log("[1] Loading execve probe...")

        programs["execve"] = BPF(
            src_file=str(sources["execve"]),
            cflags=[f"-I{ebpf_dir}"]
        )

        log("[2] Loading ptrace probe...")

        programs["ptrace"] = BPF(
            src_file=str(sources["ptrace"]),
            cflags=[f"-I{ebpf_dir}"]
        )

        log("[3] Loading TCP probe...")

        programs["tcp"] = BPF(
            src_file=str(sources["tcp"]),
            cflags=[f"-I{ebpf_dir}"]
        )

        log("[4] Attaching TCP kprobe...")

        programs["tcp"].attach_kprobe(
            event="tcp_v4_connect",
            fn_name="trace_tcp_v4_connect"
        )

        log("[5] Opening perf buffers...")

        programs["execve"]["events"].open_perf_buffer(
            handle_event,
            lost_cb=make_lost_handler("execve", args.json)
        )

        programs["ptrace"]["events"].open_perf_buffer(
            handle_event,
            lost_cb=make_lost_handler("ptrace", args.json)
        )

        programs["tcp"]["events"].open_perf_buffer(
            handle_event,
            lost_cb=make_lost_handler("tcp", args.json)
        )

        log("\n[SUCCESS] All three probes are active.")
        log("[INFO] Monitoring execve, ptrace and TCP connections.")

        log(
            "[INFO] Output format: "
            + ("JSON Lines" if args.json else "human-readable")
        )

        log("[INFO] Perf-buffer loss reporting enabled.")
        log("[INFO] Press Ctrl+C to stop.\n")

        while True:
            programs["execve"].perf_buffer_poll(timeout=100)
            programs["ptrace"].perf_buffer_poll(timeout=0)
            programs["tcp"].perf_buffer_poll(timeout=0)

    except KeyboardInterrupt:
        log("\n[INFO] Monitor stopped.")

    except Exception as error:
        print(
            f"[ERROR] Monitor failed: {error}",
            file=sys.stderr,
            flush=True
        )
        exit_code = 1

    finally:
        log("[INFO] Releasing BPF programs and perf buffers...")

        programs.clear()
        gc.collect()

        log("[INFO] Probe resources released.")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
