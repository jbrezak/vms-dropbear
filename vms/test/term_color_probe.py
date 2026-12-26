"""What does DCL's ANSI_COLOR (and the other terminal types) change in the characteristics?
(probe, not a test).  python3 vms/test/term_color_probe.py host port"""
import os, sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until

host, port = sys.argv[1], int(sys.argv[2])
t = open_transport(host, port, load_oracle())
ch = t.open_session(timeout=20)
ch.get_pty("xterm-256color", 80, 24)
ch.invoke_shell()
deadline = time.monotonic() + 120
receive_until(ch, b"$ ", deadline, wake_at=time.monotonic() + 2)

def run(cmd):
    ch.sendall(cmd.encode() + b"\r")
    return receive_until(ch, b"$ ", deadline).decode("latin-1").replace("\r", "")

FMT = ('WRITE SYS$OUTPUT "DT=",F$GETDVI("TT","DEVTYPE")," D1=",F$FAO("!XL",F$GETDVI("TT","DEVDEPEND")),'
       '" D2=",F$FAO("!XL",F$GETDVI("TT","DEVDEPEND2"))," D3=",F$FAO("!XL",F$GETDVI("TT","DEVDEPEND3"))')
def show(label):
    out = [l for l in run(FMT).splitlines() if l.startswith("DT=")]
    print("%-28s %s" % (label, out[0] if out else "?"))
show("initial")
def line_of(text, key):
    return [l.strip() for l in text.splitlines() if key in l]
for cmd in ("SET TERMINAL/DEVICE_TYPE=VT500", "SET TERMINAL/ANSI_COLOR", "SET TERMINAL/NOANSI_COLOR",
            "SET TERMINAL/DEVICE_TYPE=VT500", "SET TERMINAL/ANSI_COLOR/DEC_CRT/ADVANCED_VIDEO"):
    r = run(cmd)
    err = [l for l in r.splitlines() if l.startswith("%")]
    show(cmd[:28] + (" ERR" if err else ""))
    if err: print("   ", err[0][:110])
    print("    ", line_of(run("SHOW TERMINAL"), "DEC_CRT3"), line_of(run("SHOW TERMINAL"), "Ansi_Color")[:0])
ch.sendall(b"LOGOUT\r"); time.sleep(1); t.close()
