"""Client-initiated rekey on the VMS SSHD.

Run with the test virtualenv (vms/tools/testenv.py).  Two modes:

  Anonymous (no password): against the one-connection listener started by
  @TEST_ANON_PTY.COM.  Rekeys while typing, then rekeys while a large
  DIRECTORY listing is streaming from the VAX to the client:
    vms/test/.venv/bin/python3 \
        vms/test/sshd_vax_paramiko_rekey.py vax.example 2223 --anon

  Add  --kex sntrup761x25519-sha512@openssh.com  after --anon to use that key exchange (default
  curve25519-sha256); the same exchange is used for every rekey.

  LOGINOUT with a password (installed SSHD, prompted from the terminal):
    vms/test/.venv/bin/python3 \
        vms/test/sshd_vax_paramiko_rekey.py vax.example 2224 BUILDER
"""
import getpass
import os
import logging
import sys
import threading
import time

sys.dont_write_bytecode = True
from sshd_vax_loginout_paramiko import (load_oracle, login_channel,
                                        open_transport, receive_until)


def wait_quiet(channel, seconds=0.5, limit=5):
    end = time.monotonic() + limit
    quiet_at = time.monotonic() + seconds
    while time.monotonic() < end and time.monotonic() < quiet_at:
        if channel.recv_ready():
            channel.recv(4096)
            quiet_at = time.monotonic() + seconds
        else:
            time.sleep(0.05)


def rekey_with_typing(transport, channel, kex_count):
    stop = threading.Event()
    errors = []

    def typist():
        try:
            while not stop.is_set():
                channel.sendall(b'WRITE SYS$OUTPUT "REKEY_TICK"\r')
                stop.wait(0.4)
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=typist, daemon=True)
    thread.start()
    try:
        for attempt in range(2):
            time.sleep(1)
            before = kex_count[0]
            result = []

            def negotiate():
                try:
                    transport.renegotiate_keys()
                    result.append(None)
                except Exception as exc:
                    result.append(exc)

            worker = threading.Thread(target=negotiate, daemon=True)
            worker.start()
            worker.join(20)
            if worker.is_alive():
                raise AssertionError("rekey timed out")
            if not result or result[0] is not None:
                raise AssertionError("rekey failed: " + repr(result[0]))
            assert kex_count[0] > before, "client did not send KEXINIT"
            assert transport.is_active(), "connection closed after rekey"
            print("REKEY #{} PASS".format(attempt + 1))
    finally:
        stop.set()
        thread.join(5)
    assert not errors, "typing failed during rekey"
    wait_quiet(channel)
    channel.sendall(b'WRITE SYS$OUTPUT F$FAO("!AS!AS","REKEY_","PASS")\r')
    receive_until(channel, b"REKEY_PASS", time.monotonic() + 20)


def rekey_during_bulk(transport, channel, kex_count):
    """Rekey while the VAX is streaming a long listing; the listing must
    arrive complete (its "Total of" trailer) and the session stay usable."""
    wait_quiet(channel)
    before = kex_count[0]
    result = []

    def negotiate():
        time.sleep(0.3)
        try:
            transport.renegotiate_keys()
            result.append(None)
        except Exception as exc:
            result.append(exc)

    worker = threading.Thread(target=negotiate, daemon=True)
    channel.sendall(b"DIRECTORY/FULL SYS$LIBRARY:*.*;*\r")
    worker.start()
    data = receive_until(channel, b"Total of", time.monotonic() + 120)
    worker.join(30)
    assert not worker.is_alive(), "rekey under load timed out"
    assert result and result[0] is None, "rekey under load failed: " + repr(result)
    assert kex_count[0] > before, "client did not send KEXINIT"
    assert transport.is_active(), "connection closed after rekey under load"
    print("REKEY UNDER LOAD PASS ({} bytes streamed)".format(len(data)))
    wait_quiet(channel)


def anon_main(host, port, kex="curve25519-sha256"):
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    oracle = load_oracle()
    counts = []

    def count_kex(transport):
        counts.append(oracle._count_kex_inits(transport))

    transport = open_transport(host, port, oracle, on_created=count_kex, kex=kex)
    try:
        # the client offered only this algorithm, so a completed handshake negotiated it
        assert list(transport._preferred_kex) == [kex], transport._preferred_kex
        print("KEX {} negotiated".format(kex))
        channel = transport.open_session(timeout=15)
        channel.get_pty("vt100", 80, 24)
        channel.invoke_shell()
        receive_until(channel, b"$ ", time.monotonic() + 30,
                      wake_at=time.monotonic() + 2)
        wait_quiet(channel)
        rekey_with_typing(transport, channel, counts[-1])
        rekey_during_bulk(transport, channel, counts[-1])
        channel.sendall(b"LOGOUT\r")
        end = time.monotonic() + 20
        while not channel.closed and time.monotonic() < end:
            if channel.recv_ready():
                channel.recv(4096)
            else:
                time.sleep(0.05)
        assert channel.closed, "channel did not close after LOGOUT"
        print("SSHD VAX ANON REKEY PASS ({})".format(kex))
    finally:
        transport.close()


def main():
    if len(sys.argv) in (4, 6) and sys.argv[3] == "--anon":
        kex = "curve25519-sha256"
        if len(sys.argv) == 6:
            if sys.argv[4] != "--kex":
                raise SystemExit("usage: ... --anon [--kex ALGORITHM]")
            kex = sys.argv[5]
        anon_main(sys.argv[1], int(sys.argv[2]), kex)
        return
    if len(sys.argv) != 4:
        raise SystemExit("usage: sshd_vax_paramiko_rekey.py host port "
                         "(vms-user | --anon)")
    host, port, user = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    oracle = load_oracle()
    password = (os.environ.get("VMS_TEST_PASSWORD") or
                getpass.getpass("VMS test password: "))
    counts = []

    def count_kex(transport):
        counts.append(oracle._count_kex_inits(transport))

    transport = open_transport(host, port, oracle, on_created=count_kex)
    try:
        channel, deadline = login_channel(transport, user, password)
        wait_quiet(channel)
        rekey_with_typing(transport, channel, counts[-1])
        channel.sendall(b"LOGOUT\r")
        while not channel.closed and time.monotonic() < deadline:
            if channel.recv_ready():
                channel.recv(4096)
            else:
                time.sleep(0.05)
        assert channel.closed, "channel did not close after LOGOUT"
        print("SSHD VAX PARAMIKO REKEY PASS")
    finally:
        transport.close()


if __name__ == "__main__":
    main()
