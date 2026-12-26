"""OpenSSH client for the Dropbear-engine server on the VAX (dropbear_sshd).

  python3 vms/test/dropbear_engine_openssh.py host port [kex]

Connects with the ML-KEM hybrid (default), ssh-ed25519 and chacha20-poly1305 and
the "none" method; passes when OpenSSH reports the negotiated algorithms and a
successful authentication, then ends the connection.
"""
import subprocess
import sys
import time

host, port = sys.argv[1], sys.argv[2]
kex = sys.argv[3] if len(sys.argv) > 3 else "mlkem768x25519-sha256"
cmd = ["ssh", "-vv", "-N", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=20", "-o", "KexAlgorithms=" + kex,
       "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "Ciphers=chacha20-poly1305@openssh.com",
       "-o", "PreferredAuthentications=none", "-p", port, "anon@" + host]
deadline = time.monotonic() + 60
while True:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out, start = [], time.monotonic()
    ok = False
    for line in p.stdout:
        out.append(line)
        if 'Authenticated to' in line:
            ok = True
            break
        if time.monotonic() - start > 40:
            break
    p.terminate()
    text = "".join(out)
    if ok or "Connection refused" not in text or time.monotonic() > deadline:
        break
    time.sleep(3)
assert ok, text[-2500:]
assert "kex: algorithm: " + kex in text, text[-2500:]
assert "kex: host key algorithm: ssh-ed25519" in text
assert "kex: server->client cipher: chacha20-poly1305@openssh.com" in text
assert 'using "none"' in text
print("DROPBEAR ENGINE OPENSSH PASS", kex)
