"""Exercise VMS LOGINOUT with Paramiko plus the additions in ssh_oracle.py.

Run with the test virtualenv (vms/tools/testenv.py), for example:
  vms/test/.venv/bin/python3 vms/test/sshd_vax_loginout_paramiko.py vax.example 2224 BUILDER

The VMS password is read from the controlling terminal, not from an argument.
"""
import getpass
import socket
import sys
import time


def load_oracle():
    import ssh_oracle
    return ssh_oracle


def receive_until(channel, marker, deadline, wake_at=None):
    output = bytearray()
    woke = False
    while marker not in output:
        now = time.monotonic()
        if now >= deadline:
            raise AssertionError((marker, len(output), "timeout"))
        if wake_at is not None and not woke and now >= wake_at:
            channel.sendall(b"\r")
            woke = True
        if channel.recv_ready():
            data = channel.recv(4096)
            if not data:
                raise AssertionError((marker, len(output), "closed"))
            output.extend(data)
            continue
        if channel.closed or channel.exit_status_ready():
            raise AssertionError((marker, len(output), "closed"))
        time.sleep(0.05)
    return bytes(output)


def connect_socket(host, port):
    deadline = time.monotonic() + 10
    while True:
        try:
            return socket.create_connection((host, port), timeout=10)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)


def open_transport(host, port, oracle, on_created=None, kex="curve25519-sha256"):
    """kex: the only key exchange the client offers (the oracle has curve25519-sha256 and
    sntrup761x25519-sha512@openssh.com)."""
    import paramiko
    deadline = time.monotonic() + 15
    while True:
        sock = connect_socket(host, port)
        transport = paramiko.Transport(
            sock, packetizer_class=oracle._ChaCha20Poly1305Packetizer)
        oracle._configure_transport(transport, [kex])
        if on_created is not None:
            on_created(transport)
        try:
            transport.start_client(timeout=10)
            assert transport.auth_none("ANON") == []
            return transport
        except (EOFError, OSError, paramiko.SSHException) as exc:
            transport.close()
            retryable = ("Error reading SSH protocol banner" in str(exc) or
                         "No existing session" in str(exc))
            if time.monotonic() >= deadline or not retryable:
                raise
            time.sleep(0.5)
        except Exception:
            transport.close()
            raise


def login_channel(transport, user, password):
    channel = transport.open_session(timeout=15)
    channel.get_pty("vt100", 80, 24)
    channel.invoke_shell()
    deadline = time.monotonic() + 75
    receive_until(channel, b"Username:", deadline,
                  wake_at=time.monotonic() + 2)
    channel.sendall(user.encode("ascii") + b"\r")
    receive_until(channel, b"Password:", deadline)
    channel.sendall(password.encode("ascii") + b"\r")
    receive_until(channel, b"$ ", deadline)
    return channel, deadline


def login_once(host, port, user, password, oracle):
    transport = open_transport(host, port, oracle)
    try:
        channel, deadline = login_channel(transport, user, password)
        channel.sendall(b'WRITE SYS$OUTPUT F$FAO("!AS!AS","PARAMIKO_","PASS")\r')
        receive_until(channel, b"PARAMIKO_PASS", deadline)
        channel.sendall(b"LOGOUT\r")
        while not channel.closed and time.monotonic() < deadline:
            if channel.recv_ready():
                channel.recv(4096)
            else:
                time.sleep(0.05)
        assert channel.closed, "channel did not close after LOGOUT"
    finally:
        transport.close()


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: sshd_vax_loginout_paramiko.py host port vms-user")
    try:
        import paramiko
    except ImportError as exc:
        raise SystemExit("Use the test virtualenv (vms/tools/testenv.py)") from exc
    oracle = load_oracle()
    password = getpass.getpass("VMS test password: ")
    login_once(sys.argv[1], int(sys.argv[2]), sys.argv[3], password, oracle)
    print("SSHD VAX LOGINOUT PARAMIKO PASS")


if __name__ == "__main__":
    main()
