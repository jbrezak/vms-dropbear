"""SSH_MSG_DISCONNECT with a reason code from the Dropbear-engine server (backlog P1-7, RFC 4253 11.1).

Run with the test virtualenv (vms/tools/testenv.py) against the anonymous one-shot listener:
  python3 vms/test/dropbear_disconnect_cases.py host port <case>

Each case makes the server end the connection on a protocol error and checks the code and the fixed
text that the client receives (the server never sends its internal message):
  bad-tag        a packet with a damaged Poly1305 tag             -> 5  MAC error
  bad-length     a packet with a damaged length field            -> 2  protocol error
  kex-no-match   the client offers only diffie-hellman-group14-sha1 -> 3  key exchange failed
  before-auth    CHANNEL_OPEN before userauth                     -> 2  protocol error
  bad-version    identification string "SSH-1.0-..."              -> 8  protocol version not supported
  clean-close    the client disconnects normally; the server sends nothing (control)
"""
import logging
import os
import re
import socket
import struct
import sys
import time

import paramiko
from paramiko.message import Message

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import connect_socket, load_oracle, open_transport


class Capture(logging.Handler):
    """Paramiko logs 'Disconnect (code N): text' when the peer sends SSH_MSG_DISCONNECT."""
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.got = []

    def emit(self, record):
        m = re.match(r"Disconnect \(code (\d+)\): (.*)", record.getMessage())
        if m:
            self.got.append((int(m.group(1)), m.group(2)))


def capture_logging():
    cap = Capture()
    log = logging.getLogger("paramiko.transport")
    log.setLevel(logging.DEBUG)
    log.addHandler(cap)
    return cap


def wait_for(cap, transport, seconds=15):
    end = time.monotonic() + seconds
    while not cap.got and time.monotonic() < end:
        time.sleep(0.1)
    return cap.got[0] if cap.got else None


def expect(got, code, text):
    assert got is not None, "no SSH_MSG_DISCONNECT received"
    assert got == (code, text), "got %r, wanted %r" % (got, (code, text))
    print("DISCONNECT %d %r received" % got)


def corrupt_case(host, port, oracle, offset, code, text):
    cap = capture_logging()
    t = open_transport(host, port, oracle)
    try:
        ch = t.open_session(timeout=15)
        pk = t.packetizer
        orig = pk.write_all

        def once(packet):
            pk.write_all = orig
            bad = bytearray(packet)
            bad[offset] ^= 0x80
            return orig(bytes(bad))

        pk.write_all = once
        try:
            ch.get_pty("vt100", 80, 24)
        except (EOFError, OSError, paramiko.SSHException):
            pass
        expect(wait_for(cap, t), code, text)
    finally:
        t.close()


def started_transport(host, port, oracle):
    """Key exchange done, no authentication yet."""
    sock = connect_socket(host, port)
    t = paramiko.Transport(sock, packetizer_class=oracle._ChaCha20Poly1305Packetizer)
    oracle._configure_transport(t, ["curve25519-sha256"])
    t.start_client(timeout=15)
    return t


def before_auth(host, port, oracle):
    cap = capture_logging()
    t = started_transport(host, port, oracle)
    try:
        m = Message()
        m.add_byte(bytes([90]))              # SSH_MSG_CHANNEL_OPEN, not allowed before userauth
        m.add_string("session")
        m.add_int(0); m.add_int(65536); m.add_int(32768)
        t._send_user_message(m)
        expect(wait_for(cap, t), 2, "protocol error")
    finally:
        t.close()


def raw_exchange(host, port, ident, kexinit=None):
    """Plaintext conversation: read the server's banner, send ours (and optionally a KEXINIT
    payload), then read until the server closes. Returns the bytes after the banner line."""
    sock = connect_socket(host, port)
    sock.settimeout(20)
    data = b""
    while b"\n" not in data:
        chunk = sock.recv(256)
        assert chunk, "closed before the banner"
        data += chunk
    rest = data.split(b"\n", 1)[1]
    sock.sendall(ident)
    if kexinit is not None:
        sock.sendall(plain_packet(kexinit))
    end = time.monotonic() + 25
    while time.monotonic() < end:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, ConnectionResetError):
            break
        if not chunk:
            break
        rest += chunk
    sock.close()
    return rest


def plain_packet(payload):
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    body = bytes([pad]) + payload + b"\0" * pad
    return struct.pack(">I", len(body)) + body


def find_disconnect(buf):
    """The reason code of the first plaintext SSH_MSG_DISCONNECT in buf, or None."""
    pos = 0
    while pos + 6 <= len(buf):
        plen, pad, mtype = struct.unpack(">IBB", buf[pos:pos + 6])
        if mtype == 1 and pos + 10 <= len(buf):
            return struct.unpack(">I", buf[pos + 6:pos + 10])[0]
        pos += 4 + plen
    return None


def namelist(*names):
    text = ",".join(names).encode()
    return struct.pack(">I", len(text)) + text


def kex_no_match(host, port):
    """A KEXINIT whose key exchange list shares nothing with the server's."""
    kexinit = (bytes([20]) + b"\x42" * 16 + namelist("diffie-hellman-group14-sha1") +
               namelist("ssh-ed25519") + namelist("chacha20-poly1305@openssh.com") * 2 +
               namelist("hmac-sha2-256") * 2 + namelist("none") * 2 + namelist() * 2 +
               b"\0" + struct.pack(">I", 0))
    rest = raw_exchange(host, port, b"SSH-2.0-test\r\n", kexinit)
    code = find_disconnect(rest)
    assert code is not None, "no SSH_MSG_DISCONNECT in %d bytes" % len(rest)
    assert code == 3, "reason %d, wanted 3" % code
    print("DISCONNECT 3 received (plaintext, during key exchange)")


def bad_version(host, port):
    rest = raw_exchange(host, port, b"SSH-1.0-oldclient\r\n")
    code = find_disconnect(rest)
    assert code is not None, "no SSH_MSG_DISCONNECT in %d bytes: %s" % (len(rest), rest.hex())
    assert code == 8, "reason %d, wanted 8" % code
    print("DISCONNECT 8 received (plaintext, before key exchange)")


def clean_close(host, port, oracle):
    cap = capture_logging()
    t = open_transport(host, port, oracle)
    ch = t.open_session(timeout=15)
    ch.close()
    t.close()
    time.sleep(1)
    assert not cap.got, "server sent a DISCONNECT on a normal close: %r" % (cap.got,)
    print("NO DISCONNECT on a normal close")


def main():
    host, port, case = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    oracle = load_oracle()
    if case == "bad-tag":
        corrupt_case(host, port, oracle, -1, 5, "MAC error")
    elif case == "bad-length":
        corrupt_case(host, port, oracle, 0, 2, "protocol error")
    elif case == "kex-no-match":
        kex_no_match(host, port)
    elif case == "before-auth":
        before_auth(host, port, oracle)
    elif case == "bad-version":
        bad_version(host, port)
    elif case == "clean-close":
        clean_close(host, port, oracle)
    else:
        raise SystemExit("unknown case " + case)
    print("DISCONNECT CASE %s PASS" % case)


main()
