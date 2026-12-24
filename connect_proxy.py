#!/usr/bin/env python3
"""Relay ssh stdio through 124.64.9.117:8888 -> 127.0.0.1:22."""
import os
import select
import socket
import struct
import sys

TARGET = ("124.64.9.117", 8888)
INNER = b"127.0.0.1:22"


def rx(sock, n, timeout=8):
    sock.settimeout(timeout)
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("short SOCKS5 reply")
        data += chunk
    return data


def socks_connection(proxy):
    host, port = proxy.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=8)
    sock.sendall(b"\x05\x01\x00")
    if rx(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 greeting failed")
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET[0]) + struct.pack("!H", TARGET[1]))
    head = rx(sock, 4)
    if head[3] == 1:
        rx(sock, 6)
    elif head[3] == 3:
        n = rx(sock, 1)[0]
        rx(sock, n + 2)
    elif head[3] == 4:
        rx(sock, 18)
    if head[1] != 0:
        raise RuntimeError(f"SOCKS5 reply {head[1]}")
    return sock


def recv_until_headers(sock):
    sock.settimeout(8)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("EOF before CONNECT headers")
        data += chunk
    return data


def main():
    proxy = os.environ.get("PROXY", "")
    sock = socks_connection(proxy) if proxy else socket.create_connection(TARGET, timeout=8)
    sock.sendall(b"CONNECT " + INNER + b" HTTP/1.1\r\nHost: " + INNER + b"\r\n\r\n")
    data = recv_until_headers(sock)
    head, _, rest = data.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0]
    if not first.startswith(b"HTTP/") or b" 200 " not in first:
        raise RuntimeError("CONNECT rejected " + first.decode("latin1", "replace"))
    # ProxyCommand stdout is the remote byte stream.  The target may send its
    # SSH banner in the same recv() as the CONNECT response, so forward any
    # leftover bytes before entering the relay loop.  Never inject a synthetic
    # banner here: OpenSSH would mistake it for the server identification.
    if rest:
        sys.stdout.buffer.write(rest)
        sys.stdout.buffer.flush()
    sock.settimeout(None)
    stdin = sys.stdin.buffer
    while True:
        readable, _, _ = select.select([sock, stdin] if stdin else [sock], [], [], 20)
        if not readable:
            break
        if sock in readable:
            chunk = sock.recv(65536)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        if stdin and stdin in readable:
            chunk = stdin.read1(65536)
            if chunk:
                sock.sendall(chunk)
            else:
                stdin = None
    sock.close()


if __name__ == "__main__":
    main()
