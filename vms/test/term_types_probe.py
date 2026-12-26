"""For each VMS terminal type, let DCL's SET TERMINAL/DEVICE_TYPE set the PTD terminal and
read back the device type and characteristic words (probe, not a test).

  python3 vms/test/term_types_probe.py host port

The anonymous one-shot listener runs DCL on the PTD; the printed table is the oracle for
the SSH terminal-type mapping.
"""
import os
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until

host, port = sys.argv[1], int(sys.argv[2])
t = open_transport(host, port, load_oracle())
ch = t.open_session(timeout=20)
ch.get_pty("vt100", 80, 24)
ch.invoke_shell()
deadline = time.monotonic() + 120
receive_until(ch, b"$ ", deadline, wake_at=time.monotonic() + 2)


def run(cmd):
    ch.sendall(cmd.encode() + b"\r")
    return receive_until(ch, b"$ ", deadline).decode("latin-1").replace("\r", "")


FMT = ('WRITE SYS$OUTPUT "DT=",F$GETDVI("TT","DEVTYPE")," DEPEND=",F$FAO("!XL",F$GETDVI("TT","DEVDEPEND")),'
       '" DEPEND2=",F$FAO("!XL",F$GETDVI("TT","DEVDEPEND2"))," W=",F$GETDVI("TT","DEVBUFSIZ"),'
       '" PAGE=",F$GETDVI("TT","TT_PAGE")')
print("type     result")
print("INITIAL ", [l for l in run(FMT).splitlines() if l.startswith("DT=")])
for name in ("VT52", "VT100", "VT102", "VT200", "VT300", "VT400", "VT500", "UNKNOWN"):
    run("SET TERMINAL/DEVICE_TYPE=" + name)
    got = [l for l in run(FMT).splitlines() if l.startswith("DT=")]
    print("%-8s %s" % (name, got[0] if got else "?"))
# what SET TERMINAL changes by itself: width and page
run("SET TERMINAL/DEVICE_TYPE=VT100/WIDTH=132/PAGE=50")
print("VT100 132x50", [l for l in run(FMT).splitlines() if l.startswith("DT=")])
full = run("SHOW TERMINAL")
print(full)
ch.sendall(b"LOGOUT\r")
time.sleep(1)
t.close()
