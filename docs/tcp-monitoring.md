# TCP Connection Monitoring

## Overview

The detector monitors outbound IPv4 TCP connection attempts
using a kprobe attached to the Linux kernel function:

    tcp_v4_connect

The probe reads the destination socket address and submits
a structured event through a BCC perf buffer.

## Collected Information

- Monotonic timestamp
- Calling process ID
- User ID
- Process name
- Destination IPv4 address
- Destination TCP port

## Implementation

The probe reads the second function argument, which points
to a socket address.

It validates the address length and checks for AF_INET
before interpreting the address as sockaddr_in.

The destination IPv4 address and port are collected in
network byte order and converted in Python for display.

## Testing

The implementation was tested using a local TCP server
and client on 127.0.0.1.

The detector successfully captured:

- Client process name
- Client PID
- Destination IPv4 address
- Destination port

## Limitations

- IPv4 only.
- TCP only.
- Detection occurs at connection attempt time.
- The probe does not establish whether the connection
  ultimately succeeds.
- The source port is not currently collected.
- The implementation depends on the availability of
  the tcp_v4_connect kernel function.

A connection attempt is a security-relevant observation,
not proof of malicious activity.
