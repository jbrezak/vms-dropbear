"""Time from starting OpenSSH to "Authenticated" against a one-shot VAX listener.

  python3 vms/test/kex_timing_openssh.py host port kex-algorithm [label]

The network round trips are part of the number; compare two servers over the same route.
"""
import subprocess
import sys
import time

host, port, kex = sys.argv[1], sys.argv[2], sys.argv[3]
label = sys.argv[4] if len(sys.argv) > 4 else ""
cmd = ["ssh", "-v", "-N", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=20", "-o", "KexAlgorithms=" + kex,
       "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "Ciphers=chacha20-poly1305@openssh.com",
       "-o", "PreferredAuthentications=none", "-p", port, "anon@" + host]
deadline = time.monotonic() + 90
while True:
    start = time.monotonic()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ok, text = False, []
    for line in p.stdout:
        text.append(line)
        if "Authenticated to" in line:
            elapsed = time.monotonic() - start
            ok = True
            break
        if "kex_exchange_identification" in line or "Connection refused" in line:
            break
    p.terminate()
    if ok or time.monotonic() > deadline:
        break
    time.sleep(3)
assert ok, "".join(text)[-1500:]
print("KEX TIMING %s %s: %.2f s to authenticated" % (label, kex, elapsed))
