#!/usr/bin/env python3
"""Exercise a Naive-enabled Mihomo binary against sing-box on loopback.

Build Mihomo with scripts/naive-go.sh and supply a sing-box binary built with
with_quic. No external service or persistent certificate/config is required.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time


def receive(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise EOFError(f"unexpected EOF: {len(chunks)}/{length} bytes")
        chunks.extend(part)
    return bytes(chunks)


def new_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_server(server, mode, port, log):
    deadline = time.monotonic() + 30
    marker = f"inbound/naive[naive]: {mode} server started at 127.0.0.1:{port}"
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError("Naive server exited before ready")
        contents = log.read_text(errors="replace")
        if marker in contents and "sing-box started" in contents:
            return
        time.sleep(0.1)
    raise TimeoutError("Naive server did not become ready")


def echo_tcp(listener):
    def handle(conn):
        try:
            with conn:
                while data := conn.recv(65536):
                    conn.sendall(data)
        except OSError:
            pass
    try:
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    except OSError:
        pass


def echo_udp(listener):
    try:
        while True:
            data, peer = listener.recvfrom(65535)
            listener.sendto(data, peer)
    except OSError:
        pass


def wait_client(client, server, port):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if client.poll() is not None or server.poll() is not None:
            raise RuntimeError("test process exited before ready")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise TimeoutError("Mihomo SOCKS listener did not become ready")


def socks_request(port, command, target_port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.settimeout(10)
    try:
        sock.sendall(b"\x05\x01\x00")
        if receive(sock, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS method negotiation failed")
        sock.sendall(b"\x05" + bytes([command]) + b"\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
        head = receive(sock, 4)
        if head[:2] != b"\x05\x00":
            raise RuntimeError(f"SOCKS request failed: {head!r}")
        if head[3] == 1:
            address = socket.inet_ntoa(receive(sock, 4))
        elif head[3] == 4:
            address = socket.inet_ntop(socket.AF_INET6, receive(sock, 16))
        elif head[3] == 3:
            address = receive(sock, receive(sock, 1)[0]).decode()
        else:
            raise RuntimeError(f"unknown SOCKS address type {head[3]}")
        return sock, (address, struct.unpack("!H", receive(sock, 2))[0])
    except BaseException:
        sock.close()
        raise


def wait_tunnel_running(client, server, socks_port, probe_port):
    # The SOCKS listener and provider log precede tunnel.OnRunning. Until
    # then Mihomo silently closes external inbound connections. Exercise an
    # explicitly DIRECT loopback rule, never the Naive path, as readiness.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if client.poll() is not None or server.poll() is not None:
            raise RuntimeError("test process exited before tunnel was ready")
        try:
            with socks_request(socks_port, 1, probe_port)[0] as stream:
                stream.sendall(b"ready")
                if receive(stream, 5) == b"ready":
                    return
        except (OSError, EOFError, RuntimeError):
            pass
        time.sleep(0.1)
    raise TimeoutError("Mihomo DIRECT readiness probe failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", required=True, type=lambda s: str(Path(s).resolve()))
    parser.add_argument("--sing-box", required=True, type=lambda s: str(Path(s).resolve()))
    args = parser.parse_args()
    for binary in (args.mihomo, args.sing_box):
        if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
            parser.error(f"executable not found: {binary}")

    with tempfile.TemporaryDirectory(prefix="mihomo-naive-interop-") as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        cert, key = root / "cert.pem", root / "key.pem"
        openssl_config = root / "openssl.cnf"
        openssl_config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=localhost\n[extensions]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-config", str(openssl_config)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tcp = stack.enter_context(socket.socket())
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        probe = stack.enter_context(socket.socket())
        probe.bind(("127.0.0.1", 0))
        probe.listen()
        # TCP and UDP ephemeral ports can coincide. Keep rejected sockets
        # bound until a distinct port is allocated, so the allocator cannot
        # return the DIRECT probe port repeatedly.
        while True:
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.bind(("127.0.0.1", 0))
            if udp.getsockname()[1] != probe.getsockname()[1]:
                break
        threading.Thread(target=echo_tcp, args=(tcp,), daemon=True).start()
        threading.Thread(target=echo_tcp, args=(probe,), daemon=True).start()
        threading.Thread(target=echo_udp, args=(udp,), daemon=True).start()
        password = secrets.token_hex(16)
        for mode in ("tcp", "udp"):
            port, socks_port = new_port(socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM), new_port()
            while port == socks_port:
                socks_port = new_port()
            server_config = {"log": {"level": "debug"}, "inbounds": [{"type": "naive", "tag": "naive", "listen": "127.0.0.1", "listen_port": port, "network": mode, "users": [{"username": "interop", "password": password}], "tls": {"enabled": True, "certificate_path": str(cert), "key_path": str(key)}}], "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}
            client_config = {"socks-port": socks_port, "allow-lan": False, "mode": "rule", "log-level": "debug", "proxies": [{"name": "test-naive", "type": "naive", "server": "127.0.0.1", "port": port, "username": "interop", "password": password, "sni": "localhost", "certificate-path": str(cert), "quic": mode == "udp", "udp": True}], "rules": [f"DST-PORT,{probe.getsockname()[1]},DIRECT", "MATCH,test-naive"]}
            server_path, client_path = root / "server.json", root / "client.json"
            server_path.write_text(json.dumps(server_config))
            client_path.write_text(json.dumps(client_config))
            server_log, client_log = root / "server.log", root / "client.log"
            processes = []
            try:
                with server_log.open("w") as sl, client_log.open("w") as cl:
                    server = subprocess.Popen([args.sing_box, "run", "-c", str(server_path)], stdout=sl, stderr=subprocess.STDOUT)
                    processes.append(server)
                    wait_server(server, mode, port, server_log)
                    client = subprocess.Popen([args.mihomo, "-d", tmp, "-f", str(client_path)], stdout=cl, stderr=subprocess.STDOUT)
                    processes.append(client)
                    wait_client(client, server, socks_port)
                    wait_tunnel_running(client, server, socks_port, probe.getsockname()[1])
                    with socks_request(socks_port, 1, tcp.getsockname()[1])[0] as stream:
                        payload = b"naive-interop-tcp-" + mode.encode() + secrets.token_bytes(64)
                        stream.sendall(payload)
                        if receive(stream, len(payload)) != payload:
                            raise AssertionError("TCP echo mismatch")
                    control, relay = socks_request(socks_port, 3, 0)
                    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
                        if relay[0] != "127.0.0.1":
                            raise RuntimeError(f"SOCKS UDP relay is not loopback: {relay[0]}")
                        packet.settimeout(10)
                        payload = b"naive-interop-udp-" + mode.encode() + secrets.token_bytes(64)
                        header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp.getsockname()[1])
                        packet.sendto(header + payload, relay)
                        reply, _ = packet.recvfrom(65535)
                        if reply != header + payload:
                            raise AssertionError("UDP echo mismatch")
                    route_log = client_log.read_text(errors="replace")
                    if f"match DstPort({probe.getsockname()[1]}) using DIRECT" not in route_log:
                        raise AssertionError("readiness probe did not use DIRECT")
                    for network, target in (("TCP", tcp.getsockname()[1]), ("UDP", udp.getsockname()[1])):
                        if not any(f"[{network}]" in line and f"127.0.0.1:{target} " in line and "using test-naive" in line for line in route_log.splitlines()):
                            raise AssertionError(f"{network} did not use the Naive outbound")
                    print(f"{'HTTP/2' if mode == 'tcp' else 'HTTP/3'}: TCP and UoT UDP echo passed", flush=True)
            except BaseException:
                # Allow asynchronous tunnel errors to reach the logs before shutdown.
                time.sleep(1)
                for path in (server_log, client_log):
                    if path.exists():
                        print(f"--- {path.name} ---\n{path.read_text(errors='replace').replace(password, '[redacted]')}", flush=True)
                raise
            finally:
                for proc in processes:
                    if proc.poll() is None:
                        proc.terminate()
                for proc in processes:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    main()
