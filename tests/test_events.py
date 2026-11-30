import ctypes
import json
import socket
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from events import Event, decode_event
from main import event_to_dict


def make_sample(event, sample_size=76):
    buffer = (ctypes.c_ubyte * sample_size)()

    ctypes.memmove(
        buffer,
        ctypes.byref(event),
        ctypes.sizeof(Event)
    )

    return ctypes.cast(buffer, ctypes.c_void_p), sample_size


class EventDecoderTests(unittest.TestCase):

    def test_exec_event(self):
        event = Event()
        event.timestamp_ns = 123456789
        event.event_type = 1
        event.pid = 4242
        event.uid = 1000
        event.comm = b"testproc"

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        self.assertEqual(decoded.event_type, "EXEC")
        self.assertEqual(decoded.pid, 4242)
        self.assertEqual(decoded.uid, 1000)
        self.assertEqual(decoded.comm, "testproc")
        self.assertEqual(decoded.timestamp_ns, 123456789)

    def test_ptrace_successful_event(self):
        event = Event()
        event.timestamp_ns = 200000000
        event.event_type = 2
        event.pid = 5000
        event.uid = 1000
        event.comm = b"ptrace_test"

        ptrace = event.details.ptrace
        ptrace.request = 16
        ptrace.target_tid = 5001
        ptrace.result = 0

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        self.assertEqual(decoded.event_type, "PTRACE")
        self.assertEqual(decoded.request, 16)
        self.assertEqual(decoded.target_tid, 5001)
        self.assertEqual(decoded.result, 0)

    def test_ptrace_failed_event(self):
        event = Event()
        event.event_type = 2
        event.comm = b"ptrace_test"

        ptrace = event.details.ptrace
        ptrace.request = 16
        ptrace.target_tid = 2147483647
        ptrace.result = -3

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        self.assertEqual(decoded.result, -3)
        self.assertEqual(decoded.target_tid, 2147483647)

    def test_tcp_event(self):
        event = Event()
        event.event_type = 3
        event.pid = 6000
        event.uid = 1000
        event.comm = b"tcp_test"

        tcp = event.details.tcp

        ctypes.memmove(
            ctypes.addressof(tcp),
            socket.inet_aton("127.0.0.1"),
            4
        )

        ctypes.memmove(
            ctypes.addressof(tcp) + 4,
            struct.pack("!H", 443),
            2
        )

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        self.assertEqual(decoded.event_type, "TCP_CONNECT")
        self.assertEqual(decoded.destination_ipv4, "127.0.0.1")
        self.assertEqual(decoded.destination_port, 443)

    def test_reject_short_event(self):
        buffer = (ctypes.c_ubyte * 71)()
        data = ctypes.cast(buffer, ctypes.c_void_p)

        with self.assertRaises(ValueError):
            decode_event(data, 71)

    def test_unknown_event_type(self):
        event = Event()
        event.event_type = 99
        event.comm = b"unknown"

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        self.assertEqual(decoded.event_type, "UNKNOWN(99)")

    def test_json_serialization(self):
        event = Event()
        event.timestamp_ns = 123456789
        event.event_type = 3
        event.pid = 4242
        event.uid = 1000
        event.comm = b"json_test"

        tcp = event.details.tcp

        ctypes.memmove(
            ctypes.addressof(tcp),
            socket.inet_aton("127.0.0.1"),
            4
        )

        ctypes.memmove(
            ctypes.addressof(tcp) + 4,
            struct.pack("!H", 8080),
            2
        )

        data, size = make_sample(event)
        decoded = decode_event(data, size)

        record = event_to_dict(decoded, cpu=2)

        serialized = json.dumps(record)
        restored = json.loads(serialized)

        self.assertEqual(restored["event_type"], "TCP_CONNECT")
        self.assertEqual(restored["destination_ipv4"], "127.0.0.1")
        self.assertEqual(restored["destination_port"], 8080)
        self.assertEqual(restored["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
