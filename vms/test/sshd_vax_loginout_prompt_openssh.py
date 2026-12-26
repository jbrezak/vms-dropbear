"""Observe LOGINOUT's VMS Username prompt over the encrypted SSH PTD."""
import os
import select
import subprocess
import sys
import time


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: sshd_vax_loginout_prompt_openssh.py host port")
    client = subprocess.Popen(
        ["ssh", "-tt", "-F", "/dev/null", "-o", "BatchMode=yes",
         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "ConnectTimeout=10", "-o", "KexAlgorithms=curve25519-sha256",
         "-o", "HostKeyAlgorithms=ssh-ed25519",
         "-o", "Ciphers=chacha20-poly1305@openssh.com",
         "-o", "PreferredAuthentications=none",
         "-l", "ANON", "-p", sys.argv[2], sys.argv[1]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    output = bytearray()
    deadline = time.monotonic() + 35
    wake_at = time.monotonic() + 2
    woke = False
    try:
        while b"Username:" not in output:
            now = time.monotonic()
            if now >= deadline:
                raise AssertionError(bytes(output))
            if not woke and now >= wake_at:
                client.stdin.write(b"\r")
                client.stdin.flush()
                woke = True
            timeout = min(1.0, deadline - now)
            readable, _, _ = select.select([client.stdout], [], [], timeout)
            if readable:
                data = os.read(client.stdout.fileno(), 4096)
                if not data:
                    raise AssertionError(bytes(output))
                output.extend(data)
        assert b"Username:" in output, bytes(output)
        print("SSHD VAX LOGINOUT USERNAME PROMPT PASS")
    finally:
        if client.poll() is None:
            client.terminate()
        client.wait(timeout=5)


if __name__ == "__main__":
    main()
