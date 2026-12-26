"""Protocol-behavior cases against the Dropbear-engine server (one case per connection).

Run with the test virtualenv (vms/tools/testenv.py) against the anonymous one-shot listener:
  python3 vms/test/dropbear_engine_cases.py host port <case>

cases:
  no-pty-shell     shell without pty-req is refused (also checked for the hybrid)
  bad-tag          a packet with a damaged tag ends the connection (hybrid parity)
  bad-length       a packet with a damaged length field ends the connection
  unimplemented    an unknown message type is answered with SSH_MSG_UNIMPLEMENTED (RFC 4253 11.4)
  ignore-debug     SSH_MSG_DEBUG, SSH_MSG_IGNORE and a keepalive@openssh.com request do not end
                   the session (RFC 4253 11.2, 11.3)
  second-channel   a second session channel is refused while the first is open
  pre-auth-timeout a client that sends its banner and then goes quiet is disconnected by the
                   server within AUTH_TIMEOUT (300 s upstream; P0-1).  Takes about 5 minutes.
"""
import logging
import os
import sys
import socket
import threading
import time

import paramiko
from paramiko.message import Message

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport
from sshd_vax_paramiko_cases import corrupt_packet, no_pty_shell

MSG_UNIMPLEMENTED = 3
MSG_DEBUG = 4


def unimplemented(host, port, oracle):
    t = open_transport(host, port, oracle)
    seen = threading.Event()
    got = []

    def handler(m):
        got.append(m.get_int())
        seen.set()

    t._handler_table[MSG_UNIMPLEMENTED] = handler
    m = Message()
    m.add_byte(bytes([200]))                 # a message number nobody defines
    t._send_user_message(m)
    assert seen.wait(15), "no SSH_MSG_UNIMPLEMENTED reply"
    assert t.is_active(), "connection ended after an unknown message"
    t.close()
    print("UNIMPLEMENTED OK, sequence", got[0])


def ignore_debug(host, port, oracle):
    t = open_transport(host, port, oracle)
    m = Message()
    m.add_byte(bytes([MSG_DEBUG]))
    m.add_boolean(False)
    m.add_string("always_display off")
    m.add_string("")
    t._send_user_message(m)
    t.send_ignore(100)
    r = t.global_request("keepalive@openssh.com", wait=True)
    assert t.is_active(), "connection ended"
    chan = t.open_session(timeout=15)        # the connection still works
    chan.close()
    t.close()
    print("IGNORE/DEBUG/KEEPALIVE OK (keepalive reply:", r, ")")


def second_channel(host, port, oracle):
    t = open_transport(host, port, oracle)
    first = t.open_session(timeout=15)
    try:
        t.open_session(timeout=15)
    except paramiko.ChannelException as e:
        print("SECOND CHANNEL REFUSED:", e)
    else:
        raise AssertionError("second session channel was accepted")
    assert t.is_active()
    first.close()
    t.close()


AUTH_TIMEOUT = 300       # sysoptions.h; the server must close the connection by then


def pre_auth_timeout(host, port):
    deadline = time.monotonic() + 15
    while True:                                  # the one-shot listener may not be up yet
        try:
            sock = socket.create_connection((host, port), timeout=10)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    sock.settimeout(10)
    banner = sock.recv(256)
    assert banner.startswith(b"SSH-2.0-"), "no server banner: %r" % banner
    sock.sendall(b"SSH-2.0-idle_client\r\n")
    start = time.monotonic()
    sock.settimeout(AUTH_TIMEOUT + 60)
    try:
        while sock.recv(4096):                   # KEXINIT arrives, then nothing; EOF = closed
            pass
    except socket.timeout:
        raise AssertionError("server still holding the idle connection after %d s"
                             % (AUTH_TIMEOUT + 60))
    except ConnectionResetError:
        pass
    waited = time.monotonic() - start
    # The server times this with its own clock. An emulated VAX can run fast (1.4 times seen under SIMH), so only an
    # early close is an error here; the server's log shows the reason.
    assert waited >= AUTH_TIMEOUT / 2, "closed after only %.0f s" % waited
    sock.close()
    print("PRE-AUTH TIMEOUT OK, server closed the idle connection after %.0f s" % waited)


def main():
    host, port, case = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    if case == "pre-auth-timeout":
        pre_auth_timeout(host, port)
        print("DROPBEAR CASE %s PASS" % case)
        return
    oracle = load_oracle()
    if case == "no-pty-shell":
        no_pty_shell(host, port, oracle)
    elif case == "bad-tag":
        corrupt_packet(host, port, oracle, -1, "BAD_TAG")
    elif case == "bad-length":
        corrupt_packet(host, port, oracle, 0, "BAD_LENGTH")
    elif case == "unimplemented":
        unimplemented(host, port, oracle)
    elif case == "ignore-debug":
        ignore_debug(host, port, oracle)
    elif case == "second-channel":
        second_channel(host, port, oracle)
    else:
        raise SystemExit("unknown case " + case)
    print("DROPBEAR CASE %s PASS" % case)


main()
