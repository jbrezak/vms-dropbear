"""Drive the opt-in anonymous VAX PTD shell over OpenSSH."""
import os
import select
import subprocess
import sys
import time


def until(stream, marker, process, deadline):
    data = bytearray()
    while marker not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError((marker, bytes(data), process.poll()))
        readable, _, _ = select.select([stream], [], [], remaining)
        if not readable:
            raise AssertionError((marker, bytes(data), process.poll()))
        piece = os.read(stream.fileno(), 4096)
        if not piece:
            raise AssertionError((marker, bytes(data), process.poll()))
        data.extend(piece)
    return bytes(data)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: sshd_vax_anon_pty_openssh.py host port")
    process = subprocess.Popen(
        ["ssh", "-tt", "-F", "/dev/null", "-o", "BatchMode=yes",
         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "ConnectTimeout=10", "-o", "KexAlgorithms=curve25519-sha256",
         "-o", "HostKeyAlgorithms=ssh-ed25519",
         "-o", "Ciphers=chacha20-poly1305@openssh.com",
         "-o", "PreferredAuthentications=none",
         "-l", "ANON", "-p", sys.argv[2], sys.argv[1]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 45
        output = until(process.stdout, b"$ ", process, deadline)
        process.stdin.write(b'WRITE SYS$OUTPUT F$FAO("!AS!AS","SSH_VMS_","ANON_PTY_PASS")\r')
        process.stdin.flush()
        response = until(process.stdout, b"SSH_VMS_ANON_PTY_PASS", process, deadline)
        after_marker = response.split(b"SSH_VMS_ANON_PTY_PASS", 1)[1]
        if b"$ " not in after_marker:
            response += until(process.stdout, b"$ ", process, deadline)
        output += response
        process.stdin.write(b"LOGOUT\r")
        process.stdin.flush()
        process.wait(timeout=max(1, deadline - time.monotonic()))
        process.stdin.close()
        assert process.returncode == 0, (process.returncode, output,
                                         process.stderr.read())
        print("SSHD VAX ANON PTY OPENSSH PASS")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


if __name__ == "__main__":
    main()
