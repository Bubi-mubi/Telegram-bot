#!/usr/bin/env python3
"""Relay ssh stdio through the approved 124.64.9.117:8888 HTTP CONNECT."""
import select
import socket
import sys

TARGET = ("124.64.9.117", 8888)
INNER = b"127.0.0.1:22"


def recv_until_headers(sock, timeout=10):
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("EOF before CONNECT headers")
        data += chunk
    return data


def main():
    sock = socket.create_connection(TARGET, timeout=10)
    sock.sendall(b"CONNECT " + INNER + b" HTTP/1.1\r\nHost: " + INNER + b"\r\n\r\n")
    data = recv_until_headers(sock)
    head, _, rest = data.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0]
    if not first.startswith(b"HTTP/") or b" 200 " not in first:
        raise RuntimeError("CONNECT rejected " + first.decode("latin1", "replace"))
    if rest:
        sys.stdout.buffer.write(rest)
        sys.stdout.buffer.flush()
    sock.settimeout(None)
    while True:
        readable, _, _ = select.select([sock, sys.stdin.buffer], [], [], 20)
        if not readable:
            break
        if sock in readable:
            chunk = sock.recv(65536)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        if sys.stdin.buffer in readable:
            chunk = sys.stdin.buffer.read1(65536)
            if not chunk:
                break
            sock.sendall(chunk)
    sock.close()


if __name__ == "__main__":
    main()
