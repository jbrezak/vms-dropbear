"""Server-initiated rekey at low limits against the Dropbear-engine one-shot listener.

  python3 vms/test/dropbear_rekey_limits.py host port bytes <limit>     listener started with
        @TEST_DBEAR.COM ANON <limit>          (SSHD_REKEY_BYTES)
  python3 vms/test/dropbear_rekey_limits.py host port seconds <limit>   listener started with
        @TEST_DBEAR.COM ANON "" <limit>       (SSHD_REKEY_SECONDS)

The client never starts a key exchange itself: every KEXINIT counted here comes from the server
(Paramiko logs "kex algos:" for each one it parses; the initial handshake is excluded).
 bytes:   a DIRECTORY listing of about 300 KB streams from the VAX; with the limit at 64 KB the
          server must rekey several times while it streams, the listing must arrive complete
          ("Total of" trailer) and the session must still answer afterwards.
 seconds: the session idles for about 3.3 limits (typing a command every few seconds); the server
          must rekey at least twice on its timer and the session must still answer.
"""
import logging
import os
import re
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until


class Count(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.n = 0

    def emit(self, record):
        if record.getMessage().startswith("kex algos:"):
            self.n += 1


def main():
    host, port, mode, limit = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    oracle = load_oracle()
    counter = Count()
    log = logging.getLogger("paramiko.transport")
    log.setLevel(logging.DEBUG)
    log.addHandler(counter)

    t = open_transport(host, port, oracle)
    try:
        ch = t.open_session(timeout=15)
        ch.get_pty("vt100", 80, 24)
        ch.invoke_shell()
        receive_until(ch, b"$ ", time.monotonic() + 30, wake_at=time.monotonic() + 2)
        counter.n = 0                                  # only the server's rekeys from here on
        if mode == "bytes":
            ch.sendall(b"DIRECTORY/FULL SYS$LIBRARY:*.*;*\r")
            data = receive_until(ch, b"Total of", time.monotonic() + 180)
            expected = max(2, len(data) // limit - 1)
            print("streamed %d bytes, limit %d, server rekeys %d (wanted at least %d)"
                  % (len(data), limit, counter.n, expected))
            assert len(data) > 2 * limit, "listing too small to cross the limit twice"
            assert counter.n >= expected, "server rekeyed %d times" % counter.n
        elif mode == "seconds":
            end = time.monotonic() + limit * 3.3
            while time.monotonic() < end:
                ch.sendall(b'WRITE SYS$OUTPUT "TICK"\r')
                receive_until(ch, b"TICK", time.monotonic() + 30)
                time.sleep(min(3, limit / 3))
            print("idle %.0f s, limit %d s, server rekeys %d" % (limit * 3.3, limit, counter.n))
            assert counter.n >= 2, "server rekeyed %d times" % counter.n
        else:
            raise SystemExit("mode is bytes or seconds")
        assert t.is_active(), "connection closed"
        ch.sendall(b'WRITE SYS$OUTPUT F$FAO("!AS!AS","REKEY_","LIMITS_OK")\r')
        receive_until(ch, b"REKEY_LIMITS_OK", time.monotonic() + 30)
        ch.sendall(b"LOGOUT\r")
        end = time.monotonic() + 20
        while not ch.closed and time.monotonic() < end:
            if ch.recv_ready():
                ch.recv(4096)
            else:
                time.sleep(0.05)
        assert ch.closed, "channel did not close after LOGOUT"
    finally:
        t.close()
    print("DROPBEAR REKEY LIMITS %s PASS" % mode)


main()
