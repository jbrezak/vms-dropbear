"""Terminal type, size, resize and mode cases against the Dropbear-engine server.

Run with the test virtualenv (vms/tools/testenv.py) against the anonymous one-shot listener:
  python3 vms/test/dropbear_term_cases.py host port <case>

Every case reads the terminal back with F$GETDVI as DCL sees it and compares it with the oracle
words DCL's own SET TERMINAL/DEVICE_TYPE produced on the target (vms/test/term_types_probe.py).
"""
import os
import re
import struct
import sys
import time

import paramiko
from paramiko.common import MSG_CHANNEL_REQUEST
from paramiko.message import Message

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until

# DCL V7.3 limits a command line (255 characters), so the readback is a few short commands.
SETUP = ('DT=F$GETDVI("TT","DEVTYPE")', 'D1=F$GETDVI("TT","DEVDEPEND")', 'D2=F$GETDVI("TT","DEVDEPEND2")',
         'D3=F$GETDVI("TT","DEVDEPEND3")', 'W=F$GETDVI("TT","DEVBUFSIZ")', 'PG=F$GETDVI("TT","TT_PAGE")',
         'NE=F$GETDVI("TT","TT_NOECHO")')
SHOW = ('WRITE SYS$OUTPUT "DT=",DT," D1=",F$FAO("!XL",D1)," D2=",F$FAO("!XL",D2)," D3=",F$FAO("!XL",D3),'
        '" W=",W," PAGE=",PG," NOECHO=",NE')

# VT200 and later terminals have line editing and ANSI: the echo carries escape sequences
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[=>78]")
RESULT = re.compile(r"DT=(\d+) D1=([0-9A-F]+) D2=([0-9A-F]+) D3=([0-9A-F]+) W=(\d+) PAGE=(\d+) NOECHO=(\w+)")

# oracle: (DEVTYPE, DEVDEPEND2, DEVDEPEND3) per type, from DCL on the target
ORACLE = {"VT52": (64, 0x0, 0), "VT100": (96, 0x29001000, 0), "VT102": (98, 0x39401000, 0),
          "VT200": (110, 0x79001000, 0), "VT300": (112, 0xF9001000, 0), "VT400": (113, 0xF9001400, 0),
          "VT500": (114, 0xF9001400, 4)}
INITIAL_D2 = 0x1000        # what a fresh PTD terminal has


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


class Sess:
    def __init__(self, host, port):
        self.t = open_transport(host, port, load_oracle())
        self.ch = self.t.open_session(timeout=20)
        self.deadline = time.monotonic() + 150

    def pty(self, term, cols, rows, modes=None):
        if modes is None:
            self.ch.get_pty(term, cols, rows)
            return
        self.ch._event_pending()
        m = Message()
        m.add_byte(bytes([MSG_CHANNEL_REQUEST]))
        m.add_int(self.ch.remote_chanid)
        m.add_string("pty-req")
        m.add_boolean(True)
        m.add_string(term)
        m.add_int(cols)
        m.add_int(rows)
        m.add_int(0)
        m.add_int(0)
        m.add_string(modes)
        self.t._send_user_message(m)
        self.ch._wait_for_event()

    def shell(self):
        self.ch.invoke_shell()
        receive_until(self.ch, b"$ ", self.deadline, wake_at=time.monotonic() + 2)

    def dcl(self, cmd):
        self.ch.sendall(cmd.encode() + b"\r")
        return receive_until(self.ch, b"$ ", self.deadline).decode("latin-1").replace("\r", "")

    def chars(self):
        for cmd in SETUP:
            self.dcl(cmd)
        text = ANSI.sub("", self.dcl(SHOW))
        m = RESULT.search(text)
        if not m:
            raise Fail("no characteristics line in %r" % text[-300:])
        return {"dt": int(m.group(1)), "d1": int(m.group(2), 16), "d2": int(m.group(3), 16),
                "d3": int(m.group(4), 16), "w": int(m.group(5)), "page": int(m.group(6)), "noecho": m.group(7)}

    def settle(self, seconds=1.0):
        """A size change is queued behind the terminal's read (terminal driver, full duplex), so it takes
        effect when the application's current read completes: an empty line completes it."""
        time.sleep(seconds)
        self.dcl("")

    def close(self):
        try:
            if not self.ch.closed:
                self.ch.sendall(b"LOGOUT\r")
                time.sleep(1)
        except (OSError, paramiko.SSHException, EOFError):
            pass
        finally:
            self.t.close()


def type_case(host, port, term, vms, cols=100, rows=40):
    s = Sess(host, port)
    s.pty(term, cols, rows)
    s.shell()
    c = s.chars()
    dt, d2, d3 = ORACLE[vms]
    check(c["dt"] == dt, "%s: DEVTYPE %d want %d (%s)" % (term, c["dt"], dt, vms))
    check(c["d2"] == d2, "%s: DEVDEPEND2 %08X want %08X" % (term, c["d2"], d2))
    check(c["d3"] == d3, "%s: DEVDEPEND3 %08X want %08X" % (term, c["d3"], d3))
    check(c["w"] == cols and c["page"] == rows, "%s: size %dx%d want %dx%d" % (term, c["w"], c["page"], cols, rows))
    check(c["d1"] & 0x8000 == 0, "%s: EIGHTBIT is set (it must stay off by default): %08X" % (term, c["d1"]))
    check(c["d1"] & 0x100, "%s: MECHTAB (Tab) not set: %08X" % (term, c["d1"]))
    check(c["d1"] >> 24 == rows, "%s: page byte %02X want %02X" % (term, c["d1"] >> 24, rows))
    print("TERM %s -> %s %s" % (term, vms, c))
    s.close()


def case_xterm256(h, p): type_case(h, p, "xterm-256color", "VT200")
def case_xterm(h, p): type_case(h, p, "xterm", "VT200")
def case_kitty(h, p): type_case(h, p, "xterm-kitty", "VT200", 120, 50)
def case_alacritty(h, p): type_case(h, p, "alacritty", "VT200", 90, 30)
def case_screen(h, p): type_case(h, p, "screen-256color", "VT102", 80, 24)
def case_tmux(h, p): type_case(h, p, "tmux-256color", "VT102", 132, 43)
def case_linux(h, p): type_case(h, p, "linux", "VT102")
def case_vt100(h, p): type_case(h, p, "vt100", "VT100", 80, 24)
def case_vt320(h, p): type_case(h, p, "vt320", "VT300")
def case_vt420(h, p): type_case(h, p, "vt420", "VT400")
def case_vt520(h, p): type_case(h, p, "vt520", "VT500")
def case_unknown(h, p): type_case(h, p, "wibble-term", "VT102")


def case_dumb(h, p):
    s = Sess(h, p)
    s.pty("dumb", 100, 40)
    s.shell()
    c = s.chars()
    check(c["dt"] == 0 and c["d2"] == INITIAL_D2, "dumb: type must stay unchanged: %s" % c)
    check(c["w"] == 100 and c["page"] == 40, "dumb: size still applies: %s" % c)
    print("TERM dumb ->", c)
    s.close()


def case_zero_size(h, p):
    s = Sess(h, p)
    s.pty("vt100", 0, 0)
    s.shell()
    c = s.chars()
    check(c["w"] == 80 and c["page"] == 24, "zero size must leave the default 80x24: %s" % c)
    print("zero size ->", c)
    s.close()


def case_clamp(h, p):
    s = Sess(h, p)
    s.pty("vt100", 5000, 9000)
    s.shell()
    c = s.chars()
    check(c["w"] == 511 and c["page"] == 255, "size must clamp to 511x255: %s" % c)
    print("clamp ->", c)
    s.close()


def case_resize(h, p):
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 40)
    s.shell()
    s.ch.resize_pty(width=132, height=50)
    s.settle()
    c = s.chars()
    check(c["w"] == 132 and c["page"] == 50, "resize to 132x50 not applied: %s" % c)
    check(c["dt"] == 110 and c["d2"] == ORACLE["VT200"][1], "resize must not disturb the type: %s" % c)
    s.ch.resize_pty(width=0, height=60)           # a zero dimension is ignored
    s.settle()
    c = s.chars()
    check(c["w"] == 132 and c["page"] == 60, "zero width must be ignored: %s" % c)
    print("resize ->", c)
    s.close()


def case_resize_storm(h, p):
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 40)
    s.shell()
    sizes = [(132, 43), (80, 24), (100, 30), (120, 40), (80, 24), (132, 60), (90, 25)]
    for _ in range(30):
        for w, hh in sizes:
            s.ch.resize_pty(width=w, height=hh)
    s.ch.resize_pty(width=97, height=33)
    s.settle(2.0)
    c = s.chars()
    check(c["w"] == 97 and c["page"] == 33, "final size 97x33 not applied after 211 resizes: %s" % c)
    check(c["dt"] == 110, "type disturbed by the storm: %s" % c)
    print("resize storm ->", c)
    s.close()


def case_resize_before_shell(h, p):
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 40)
    s.ch.resize_pty(width=111, height=44)          # between pty-req and shell
    time.sleep(0.5)
    s.shell()
    c = s.chars()
    check(c["w"] == 111 and c["page"] == 44, "resize before the shell not used: %s" % c)
    print("resize before shell ->", c)
    s.close()


def case_dont_fight(h, p):
    """A client repeating its old size must not undo a deliberate SET TERMINAL/WIDTH on the VMS side."""
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 40)
    s.shell()
    s.dcl("SET TERMINAL/WIDTH=132")
    s.settle(1.0)
    c = s.chars()
    check(c["w"] == 132, "SET TERMINAL/WIDTH=132 did not take: %s" % c)
    s.ch.resize_pty(width=100, height=40)          # the size the client reported last: ignored
    s.settle(1.5)
    c = s.chars()
    check(c["w"] == 132, "a repeated client size undid the VMS-side width: %s" % c)
    s.ch.resize_pty(width=110, height=45)          # a real change still applies
    s.settle(1.5)
    c = s.chars()
    check(c["w"] == 110 and c["page"] == 45, "a new client size was not applied: %s" % c)
    print("don't fight ->", c)
    s.close()


def case_echo_off(h, p):
    modes = bytes([53]) + struct.pack(">I", 0) + bytes([0])
    s = Sess(h, p)
    s.pty("vt100", 80, 24, modes)
    s.shell()
    c = s.chars()
    check(c["noecho"] in ("TRUE", "1"), "ECHO=0 did not select no-echo: %s" % c)
    print("echo off ->", c)
    s.close()


def case_modes_long(h, p):
    modes = b""
    for op, val in ((1, 3), (2, 28), (3, 127), (4, 21), (5, 4), (6, 0), (7, 0), (8, 17), (9, 19), (10, 26),
                    (12, 18), (13, 23), (14, 22), (18, 15), (30, 0), (31, 0), (32, 0), (33, 0), (34, 0), (35, 0),
                    (36, 1), (37, 1), (38, 1), (39, 1), (40, 0), (41, 1), (42, 1), (50, 1), (51, 1), (53, 1),
                    (54, 1), (55, 1), (56, 0), (57, 0), (58, 0), (59, 1), (60, 1), (61, 1), (62, 0), (70, 1),
                    (71, 0), (72, 1), (73, 0), (74, 0), (75, 0), (90, 1), (91, 1), (92, 0), (93, 0)):
        modes += bytes([op]) + struct.pack(">I", val)
    modes += b"\x00"
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 30, modes)
    s.shell()
    c = s.chars()
    check(c["w"] == 100 and c["page"] == 30 and c["dt"] == 110, "OpenSSH-sized modes string: %s" % c)
    check(c["noecho"] in ("FALSE", "0"), "ECHO=1 must leave echo on: %s" % c)
    check(c["d1"] & 0x8000 == 0, "CS8 in the modes must not turn EIGHTBIT on: %08X" % c["d1"])
    print("long modes ->", c)
    s.close()


def case_bad_pty_req(h, p):
    s = Sess(h, p)
    s.ch._event_pending()
    m = Message()
    m.add_byte(bytes([MSG_CHANNEL_REQUEST]))
    m.add_int(s.ch.remote_chanid)
    m.add_string("pty-req")
    m.add_boolean(True)
    m.add_string("vt100")                          # dimensions missing: malformed
    s.t._send_user_message(m)
    try:
        s.ch._wait_for_event()
    except paramiko.SSHException:
        pass
    else:
        raise Fail("a malformed pty-req was accepted")
    check(s.t.is_active(), "the connection ended after a malformed pty-req")
    try:                                           # the refused channel still counts: one session per connection
        s.t.open_session(timeout=20).close()
    except paramiko.ChannelException as e:
        print("second channel while the first is open:", e)
    print("malformed pty-req refused, connection still up")
    s.close()


def case_loginout_resize(h, p):
    """LOGINOUT mode: the size in pty-req is applied at creation; a later window-change cannot be
    applied (a channel to the terminal is refused with SS$_DEVALLOC once the user's process owns it,
    and one held earlier stops LOGINOUT from prompting) but must be accepted without harm."""
    s = Sess(h, p)
    s.pty("xterm-256color", 100, 40)
    s.ch.invoke_shell()
    out = receive_until(s.ch, b"Username:", s.deadline, wake_at=time.monotonic() + 2)
    check(b"Username:" in out, "no LOGINOUT prompt")
    s.ch.resize_pty(width=120, height=50)
    time.sleep(1.5)
    check(s.t.is_active() and not s.ch.closed, "the session ended after a window-change in LOGINOUT mode")
    print("LOGINOUT prompt shown; window-change accepted harmlessly")
    s.close()


CASES = {k[5:].replace("_", "-"): v for k, v in dict(globals()).items() if k.startswith("case_")}

if __name__ == "__main__":
    host, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    if name not in CASES:
        raise SystemExit("unknown case %s; cases: %s" % (name, " ".join(sorted(CASES))))
    try:
        CASES[name](host, port)
    except Fail as e:
        print("FAIL", name, e)
        sys.exit(1)
    print("DROPBEAR TERM CASE %s PASS" % name)
