import ctypes
from dataclasses import dataclass


class Event(ctypes.Structure):
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("event_type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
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

    return DecodedEvent(
        timestamp_ns=raw_event.timestamp_ns,
        event_type=EVENT_TYPES.get(
            raw_event.event_type,
            f"UNKNOWN({raw_event.event_type})"
        ),
        pid=raw_event.pid,
        uid=raw_event.uid,
        comm=comm,
    )
