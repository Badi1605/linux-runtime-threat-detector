import ctypes
import socket
from dataclasses import dataclass


class PtraceData(ctypes.Structure):
    _fields_ = [
        ("request", ctypes.c_uint32),
        ("target_tid", ctypes.c_int32),
        ("result", ctypes.c_int64),
        ("addr", ctypes.c_uint64),
        ("data", ctypes.c_uint64),
    ]


class TcpData(ctypes.Structure):
    _fields_ = [
        ("destination_ipv4", ctypes.c_uint32),
        ("destination_port", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
    ]


class EventDetails(ctypes.Union):
    _fields_ = [
        ("ptrace", PtraceData),
        ("tcp", TcpData),
    ]


class Event(ctypes.Structure):
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("event_type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("details", EventDetails),
    ]


EVENT_TYPES = {
    1: "EXEC",
    2: "PTRACE",
    3: "TCP_CONNECT",
}


@dataclass(frozen=True)
class DecodedEvent:
    timestamp_ns: int
    event_type: str
    pid: int
    uid: int
    comm: str
    request: int | None = None
    target_tid: int | None = None
    result: int | None = None
    addr: int | None = None
    data: int | None = None
    destination_ipv4: str | None = None
    destination_port: int | None = None


def decode_event(data, sample_size):
    expected_size = ctypes.sizeof(Event)

    if sample_size < expected_size:
        raise ValueError(
            f"Event too small: received {sample_size}, "
            f"expected at least {expected_size} bytes"
        )

    raw_event = ctypes.cast(
        data,
        ctypes.POINTER(Event)
    ).contents

    comm = bytes(raw_event.comm).split(b"\0", 1)[0].decode(
        "utf-8",
        errors="replace"
    )

    event = DecodedEvent(
        timestamp_ns=raw_event.timestamp_ns,
        event_type=EVENT_TYPES.get(
            raw_event.event_type,
            f"UNKNOWN({raw_event.event_type})"
        ),
        pid=raw_event.pid,
        uid=raw_event.uid,
        comm=comm,
    )

    if raw_event.event_type == 2:
        ptrace = raw_event.details.ptrace

        event = DecodedEvent(
            **{
                **event.__dict__,
                "request": ptrace.request,
                "target_tid": ptrace.target_tid,
                "result": ptrace.result,
                "addr": ptrace.addr,
                "data": ptrace.data,
            }
        )

    elif raw_event.event_type == 3:
        tcp = raw_event.details.tcp

        ip_bytes = ctypes.string_at(
            ctypes.addressof(tcp),
            4
        )

        destination_ipv4 = socket.inet_ntoa(ip_bytes)
        destination_port = socket.ntohs(tcp.destination_port)

        event = DecodedEvent(
            **{
                **event.__dict__,
                "destination_ipv4": destination_ipv4,
                "destination_port": destination_port,
            }
        )

    return event
