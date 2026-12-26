"""Rekey throttling against the Dropbear-engine one-shot listener (backlog P1-5, vms/vms_throttle.c).

  python3 vms/test/dropbear_rekey_throttle.py host port trips        listener: @TEST_DBEAR.COM ANON "" "" 4 60
  python3 vms/test/dropbear_rekey_throttle.py host port slides [window] listener: @TEST_DBEAR.COM ANON "" "" 2 <window>

trips:  burst 4 in 60 s. The client starts key exchanges back to back; the first four must succeed and the fifth must end
        the connection with SSH_MSG_DISCONNECT reason 2 ("protocol error", the fixed text for protocol errors).
slides: burst 2 in a sliding window. Two rekeys, a pause longer than the window, two more: all four must succeed
        (old requests age out), and a third inside the window must then be refused. The default window is 8 s;
        pass a longer window on a slow target so each rekey completes inside it.
The client starts every rekey here (Paramiko's renegotiate_keys); a server-initiated rekey is never counted."""
import logging
import os
import re
import sys
import time

import paramiko

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.got = []

    def emit(self, record):
        m = re.match(r"Disconnect \(code (\d+)\): (.*)", record.getMessage())
        if m:
            self.got.append((int(m.group(1)), m.group(2)))


def rekey(t):
    """One client-initiated key exchange; True if the connection is still up afterwards."""
    try:
        t.renegotiate_keys()
    except (EOFError, OSError, paramiko.SSHException):
        return False
    return t.is_active()


def wait_disconnect(cap, seconds=20):
    end = time.monotonic() + seconds
    while not cap.got and time.monotonic() < end:
        time.sleep(0.1)
    return cap.got[0] if cap.got else None


def main():
    host, port, case = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    window = int(sys.argv[4]) if len(sys.argv) > 4 else 8
    oracle = load_oracle()
    cap = Capture()
    log = logging.getLogger("paramiko.transport")
    log.setLevel(logging.DEBUG)
    log.addHandler(cap)
    t = open_transport(host, port, oracle)
    try:
        if case == "trips":
            ok = 0
            for n in range(1, 7):
                if not rekey(t):
                    break
                ok += 1
            print("rekeys that succeeded: %d" % ok)
            assert ok == 4, "wanted exactly 4 successful rekeys, got %d" % ok
            got = wait_disconnect(cap)
            assert got == (2, "protocol error"), "disconnect %r" % (got,)
            print("DISCONNECT %d %r after the burst" % got)
        elif case == "slides":
            assert rekey(t) and rekey(t), "first two rekeys must work"
            time.sleep(window + 1)                         # age the earlier requests out
            assert rekey(t) and rekey(t), "the window did not slide: rekeys after the pause were refused"
            print("4 rekeys after a %d s window pause: allowed" % window)
            ok = rekey(t)                                  # a third inside the window
            got = wait_disconnect(cap) if not ok else None
            assert not ok and got == (2, "protocol error"), "third rekey inside the window was not refused (ok=%s, %r)" % (ok, got)
            print("third inside the window refused: DISCONNECT %d %r" % got)
        else:
            raise SystemExit("unknown case " + case)
    finally:
        t.close()
    print("REKEY THROTTLE %s PASS" % case)


main()
