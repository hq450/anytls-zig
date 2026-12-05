#!/usr/bin/env python3
"""Loopback interoperability tests. Pass the path to a native anytls-zig build."""
import contextlib
import hashlib
import queue
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

BINARY = str(Path(sys.argv.pop(1)).resolve())
# Fixed sizes make the updated policy observable across physical sessions.
SCHEME = b'stop=4\n0=41-41\n1=222-222\n2=256-256,c,900-900\n3=72-72'
HEADER = struct.Struct('!BIH')

def readn(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError
        buf += part
    return bytes(buf)

def frame(cmd, sid, data=b''):
    return HEADER.pack(cmd, sid, len(data)) + data

class Peer:
    def __init__(self, context):
        self.context = context
        self.events = queue.Queue()
        self.errors = []
        self.waste = set()
        self.listener = socket.create_server(('127.0.0.1', 0))
        self.listener.settimeout(.2)
        self.running = True
        self.thread = threading.Thread(target=self.accept)
        self.thread.start()

    def accept(self):
        number = 0
        while self.running:
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            number += 1
            threading.Thread(target=self.serve, args=(raw, number), daemon=True).start()

    def serve(self, raw, number):
        try:
            with self.context.wrap_socket(raw, server_side=True) as s:
                s.settimeout(45)
                assert readn(s, 32) == hashlib.sha256(b'test').digest()
                auth_len = int.from_bytes(readn(s, 2), 'big')
                assert auth_len == (30 if number == 1 else 41), (number, auth_len)
                readn(s, auth_len)
                settings = False
                addresses = set()
                while True:
                    cmd, sid, length = HEADER.unpack(readn(s, 7))
                    data = readn(s, length)
                    if cmd == 4:
                        assert not settings
                        settings = True
                        if number == 1:
                            update = frame(6, 0, SCHEME)
                            s.sendall(update[:13])
                            s.sendall(update[13:] + frame(10, 0, b'v=2'))
                        else:
                            assert b'padding-md5=' + hashlib.md5(SCHEME).hexdigest().encode() in data
                            s.sendall(frame(10, 0, b'v=2'))
                    elif cmd == 0:
                        self.waste.add((number,length))
                    elif cmd == 1:
                        assert settings
                        addresses.add(sid)
                        self.events.put(('open', number, sid))
                    elif cmd == 2 and sid in addresses:
                        addresses.remove(sid)
                        if sid > 1:
                            # Old control/data can be in flight when the next stream opens.
                            s.sendall(frame(3, sid-1) + frame(2, sid-1, b'old'))
                        s.sendall(frame(7, sid))
                    elif cmd == 2:
                        out = frame(2, sid, data)
                        s.sendall(out[:3])
                        s.sendall(out[3:])
                        if data == b'remote-fin':
                            s.sendall(frame(3, sid))
                        if data == b'peer-close':
                            return
                    elif cmd == 3:
                        s.sendall(frame(8, 0))
                    elif cmd == 9:
                        self.events.put(('heart', number, sid))
        except (EOFError, ConnectionError, ssl.SSLError):
            pass
        except Exception as exc:
            self.errors.append(exc)
        finally:
            self.events.put(('close', number, 0))

    def expect(self, expected, timeout=5):
        event = self.events.get(timeout=timeout)
        if event != expected:
            raise AssertionError((expected, event))

class SessionTest(unittest.TestCase):
    def test_stream_lifetimes(self):
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as clean:
            key, cert = (str(Path(d)/n) for n in ('key','cert'))
            subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert,key)
            peer = Peer(ctx)
            clean.callback(peer.thread.join)
            clean.callback(peer.listener.close)
            clean.callback(setattr,peer,'running',False)
            with socket.create_server(('127.0.0.1',0)) as reserved:
                port = reserved.getsockname()[1]
            client = subprocess.Popen([BINARY,'-l',f'127.0.0.1:{port}','-server',f'127.0.0.1:{peer.listener.getsockname()[1]}','-p','test','-sni','localhost','--insecure'],stderr=subprocess.DEVNULL)
            clean.callback(client.wait)
            clean.callback(client.terminate)
            def request(text):
                for _ in range(100):
                    try:
                        s = socket.create_connection(('127.0.0.1',port), 4)
                        break
                    except ConnectionRefusedError:
                        time.sleep(.02)
                else:
                    self.fail('SOCKS listener did not start')
                with s:
                    s.sendall(b'\x05\x01\x00')
                    self.assertEqual(readn(s,2),b'\x05\x00')
                    s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50')
                    self.assertEqual(readn(s,10)[:2],b'\x05\x00')
                    s.sendall(text)
                    self.assertEqual(readn(s,len(text)),text)
                    if text in (b'remote-fin',b'peer-close'):
                        self.assertEqual(s.recv(1),b'')
            request(b'remote-fin')
            peer.expect(('open', 1, 1))
            request(b'local-fin')
            peer.expect(('open', 1, 2))
            peer.expect(('heart', 1, 0), 9)
            request(b'peer-close')
            peer.expect(('open', 1, 3))
            peer.expect(('close', 1, 0))
            request(b'remote-fin')
            peer.expect(('open', 2, 1))
            peer.expect(('close', 2, 0), 39)
            request(b'remote-fin')
            peer.expect(('open', 3, 1))
            self.assertFalse(peer.errors,peer.errors)
            # Packet 2 on session 2 is a 7-byte PSH header plus 'remote-fin'.
            self.assertIn((2, 256 - 7 - len(b'remote-fin') - 7), peer.waste)

if __name__=='__main__':
    unittest.main()
