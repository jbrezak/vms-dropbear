"""Show what the VAX PTD terminal looks like for a requested TERM and size (probe, not a test).

  python3 vms/test/term_probe.py host port [term [cols rows]]

Runs against the anonymous one-shot listener (dropbear_sshd or the hybrid sshd), requests a
pty, and prints SHOW TERMINAL plus the $GETDVI values an application would see.
"""
import os
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until

host, port = sys.argv[1], int(sys.argv[2])
term = sys.argv[3] if len(sys.argv) > 3 else "xterm-256color"
cols = int(sys.argv[4]) if len(sys.argv) > 4 else 100
rows = int(sys.argv[5]) if len(sys.argv) > 5 else 40
t = open_transport(host, port, load_oracle())
ch = t.open_session(timeout=20)
ch.get_pty(term, cols, rows)
ch.invoke_shell()
deadline = time.monotonic() + 60
receive_until(ch, b"$ ", deadline, wake_at=time.monotonic() + 2)
ch.sendall(b"SHOW TERMINAL\r")
out = receive_until(ch, b"$ ", deadline)
ch.sendall(b'WRITE SYS$OUTPUT "DEVTYPE=",F$GETDVI("TT","DEVTYPE")," WIDTH=",F$GETDVI("TT","DEVBUFSIZ")," PAGE=",F$GETDVI("TT","TT_PAGE")\r')
out += receive_until(ch, b"$ ", deadline)
print("requested:", term, cols, "x", rows)
print(out.decode("latin-1").replace("\r", ""))
ch.sendall(b"LOGOUT\r")
time.sleep(1)
t.close()
