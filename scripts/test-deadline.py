#!/usr/bin/env python3
"""Exercise the production resolver and dialer in a private Linux network namespace."""
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def read_bytes(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)


def dns_server(sock, delay):
    def answer(query, sender, wait):
        end = 12
        while query[end]:
            end += query[end] + 1
        ipv4 = query[end + 1:end + 3] == b'\x00\x01'
        reply = query[:2] + struct.pack('!HHHHH', 0x8180, 1, int(ipv4), 0, 0)
        reply += query[12:end + 5]
        if ipv4:
            reply += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton('127.0.0.1')
        time.sleep(wait)
        sock.sendto(reply, sender)

    while True:
        query, sender = sock.recvfrom(1024)
        threading.Thread(target=answer, args=(query, sender, delay[0]), daemon=True).start()


def tls_server(listener, context, delay):
    def handshake(sock, wait):
        with sock:
            time.sleep(wait)
            try:
                with context.wrap_socket(sock, server_side=True) as tls:
                    read_bytes(tls, 34)
                    time.sleep(.3)
            except OSError:
                pass  # Timeout cases intentionally disconnect during the handshake.

    while True:
        sock, _ = listener.accept()
        threading.Thread(target=handshake, args=(sock, delay[1]), daemon=True).start()


def socks_connection(port):
    for _ in range(100):
        try:
            return socket.create_connection(('127.0.0.1', port), 2)
        except ConnectionRefusedError:
            time.sleep(.02)
    raise AssertionError('local SOCKS listener did not start')


def run_case(binary, server_port, limit, expected):
    args = [binary, '-server', f'fixture.anytls.invalid:{server_port}', '-p', 'test',
            '-l', '127.0.0.1:38990', '-sni', 'anytls-qa.invalid', '--insecure',
            '--dial-timeout', str(limit)]
    with subprocess.Popen(args, stderr=subprocess.DEVNULL) as client:
        try:
            with socks_connection(38990) as sock:
                sock.settimeout(limit + 1)
                sock.sendall(b'\x05\x01\x00')
                assert read_bytes(sock, 2) == b'\x05\x00'
                start = time.monotonic()
                sock.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50')
                connected = read_bytes(sock, 10)[:2] == b'\x05\x00'
                elapsed = time.monotonic() - start
                assert connected == expected, (connected, expected, elapsed)
                if not expected:
                    assert limit - .1 <= elapsed <= limit + .25, elapsed
                    # Linux lists children per task, including those of resolver workers.
                    time.sleep(.05)
                    for children in Path(f'/proc/{client.pid}/task').glob('*/children'):
                        assert not children.read_text().strip()
                return elapsed
        finally:
            client.terminate()


def isolated(binary):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('leaf.crt', 'leaf.key')
    delay = [0., 0.]
    with socket.create_server(('127.0.0.1', 0)) as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.bind(('127.0.0.1', 53))
        threading.Thread(target=dns_server, args=(dns, delay), daemon=True).start()
        threading.Thread(target=tls_server, args=(listener, context, delay), daemon=True).start()
        for dns_wait, tls_wait, limit, expected in [
            (.60, .05, 1, True), (.05, .60, 1, True), (.60, .60, 1, False),
            (.60, .60, 2, True), (2.2, 0, 1, False), (.01, 10.3, 12, True)
        ]:
            delay[:] = [dns_wait, tls_wait]
            elapsed = run_case(binary, listener.getsockname()[1], limit, expected)
            print(f'DNS={dns_wait} TLS={tls_wait} budget={limit} success={expected} elapsed={elapsed:.3f}', flush=True)


def main():
    binary = Path(sys.argv[1]).resolve()
    if '--isolated' in sys.argv:
        return isolated(binary)
    with tempfile.TemporaryDirectory() as work:
        Path(work, 'resolv.conf').write_text('nameserver 127.0.0.1\n')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-days', '1', '-subj', '/CN=anytls-qa.invalid', '-keyout', 'leaf.key',
                        '-out', 'leaf.crt'], cwd=work, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['unshare', '-Urnm', 'sh', '-ec',
                        'ip link set lo up; mount --bind "$PWD/resolv.conf" /etc/resolv.conf; exec "$@"',
                        'sh', sys.executable, str(Path(__file__).resolve()), str(binary), '--isolated'],
                       cwd=work, check=True)


if __name__ == '__main__':
    main()
