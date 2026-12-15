"""Controlled guest streams for the native desktop process contracts."""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


def read_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        part = stream.recv(count - len(result))
        assert part, bytes(result)
        result.extend(part)
    return bytes(result)


def read_head(stream):
    result = bytearray()
    while not result.endswith(b"\r\n\r\n"):
        part = stream.recv(1)
        if not part:
            return bytes(result)
        result.extend(part)
        assert len(result) < 65536
    return bytes(result)


def raw_request(port, method, path, *, host=None, headers=(), body=b""):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as stream:
        head = (f"{method} {path} HTTP/1.1\r\nHost: {host or f'127.0.0.1:{port}'}\r\n"
                f"Connection: close\r\nContent-Length: {len(body)}\r\n")
        stream.sendall(head.encode() + b"".join(f"{key}: {value}\r\n".encode("latin1")
                                               for key, value in headers) + b"\r\n" + body)
        response = bytearray()
        while part := stream.recv(65536):
            response.extend(part)
        return bytes(response)


def status(response):
    return int(response.split(b"\r\n", 1)[0].split()[1])


def closed_connection(stream, *, timeout=7):
    stream.settimeout(timeout)
    while stream.recv(64):
        pass


def viewer_message(stream, agent):
    stream.sendall(b"\x82\x85\0\0\0\0hello")
    while True:
        opcode, size = read_exact(stream, 2)
        payload = read_exact(stream, size)
        if opcode != 0x89:
            break
        stream.sendall(bytes([0x8A, size | 0x80, 0, 0, 0, 0]) + payload)
    assert opcode == 0x82 and payload == f"{agent}:hello".encode()


def preview_viewer(port, agent, cookie, path="/websockify"):
    stream = socket.create_connection(("127.0.0.1", port), timeout=10)
    stream.sendall((f"GET {path} HTTP/1.1\r\nHost: {agent}.localhost:{port}\r\n"
                    f"Origin: http://{agent}.localhost:{port}\r\nCookie: {cookie}\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode())
    head = read_head(stream)
    assert status(head) == 101, head
    assert f"X-SafeYolo-Agent: {agent}\r\n".encode() in head
    viewer_message(stream, agent)
    return stream


def preview_guest(stream, agent):
    head = read_head(stream)
    assert b"X-SafeYolo-Preview: 1\r\n" in head, head
    assert b"safeyolo_preview_token_" not in head and b"X-Forwarded-" not in head
    if b"Upgrade: websocket\r\n" in head:
        stream.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
        while first := stream.recv(1):
            second = stream.recv(1)
            if not second:
                break  # Match the guest observer's header EOF during shutdown.
            header = first + second
            assert header[1] & 0x80
            mask = read_exact(stream, 4)
            payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(read_exact(stream, header[1] & 0x7F)))
            if header[0] == 0x89:
                opcode, reply = 0x8A, payload
            else:
                assert header[0] == 0x82
                opcode, reply = 0x82, agent.encode() + b":" + payload
            stream.sendall(bytes([opcode, len(reply)]) + reply)
    elif head.startswith(b"GET /stream HTTP/1.1\r\n"):
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\nhello")
        stream.recv(1)
    else:
        stream.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(agent)}\r\nConnection: close\r\n\r\n{agent}".encode())


@contextmanager
def guest_server(path, handler):
    """Join guest observers and propagate their assertions to the test driver."""
    stopped = threading.Event()
    connections, results = [], []
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(max_workers=16) as workers:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(0.1)

        def serve(stream):
            with stream:
                try:
                    handler(stream)
                except OSError:
                    if not stopped.is_set():
                        raise

        def accept():
            while not stopped.is_set():
                try:
                    stream, _ = listener.accept()
                except TimeoutError:
                    continue
                connections.append(stream)
                results.append(workers.submit(serve, stream))

        accepting = workers.submit(accept)
        try:
            yield listener
        finally:
            stopped.set()
            accepting.result(timeout=3)
            for stream in connections:
                if stream.fileno() != -1:
                    try:
                        stream.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass  # The guest can have closed between fileno and shutdown.
            for result in results:
                result.result(timeout=3)
