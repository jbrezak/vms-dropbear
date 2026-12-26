"""Small LOGINOUT regression set using the Paramiko packetizer of ssh_oracle.py.

Run with the test virtualenv (vms/tools/testenv.py), for example:
  vms/test/.venv/bin/python3 \
      vms/test/sshd_vax_paramiko_cases.py vax.example 2224 BUILDER
"""
import getpass
import logging
import sys

import paramiko

sys.dont_write_bytecode = True
from sshd_vax_loginout_paramiko import (load_oracle, login_once,
                                        open_transport)


def no_pty_shell(host, port, oracle):
    transport = open_transport(host, port, oracle)
    try:
        channel = transport.open_session(timeout=15)
        try:
            channel.invoke_shell()
        except paramiko.SSHException:
            pass
        else:
            raise AssertionError("shell without pty-req was accepted")
        channel.close()
    finally:
        transport.close()
    print("NO_PTY_SHELL REJECTED")


def corrupt_packet(host, port, oracle, offset, label):
    transport = open_transport(host, port, oracle)
    try:
        channel = transport.open_session(timeout=15)
        packetizer = transport.packetizer
        original_write = packetizer.write_all
        damaged_packet = False

        def corrupt_once(packet):
            nonlocal damaged_packet
            packetizer.write_all = original_write
            damaged = bytearray(packet)
            damaged[offset] ^= 0x80
            damaged_packet = True
            return original_write(bytes(damaged))

        packetizer.write_all = corrupt_once
        try:
            channel.get_pty("vt100", 80, 24)
        except (EOFError, OSError, paramiko.SSHException):
            pass
        else:
            raise AssertionError(label + " packet was accepted")
        assert damaged_packet, label + " did not modify a packet"
    finally:
        transport.close()
    print(label + " REJECTED")


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: sshd_vax_paramiko_cases.py host port vms-user")
    host, port, user = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    oracle = load_oracle()
    password = getpass.getpass("VMS test password: ")
    no_pty_shell(host, port, oracle)
    corrupt_packet(host, port, oracle, -1, "BAD_TAG")
    corrupt_packet(host, port, oracle, 0, "BAD_LENGTH")
    login_once(host, port, user, password, oracle)
    print("LOGIN_AFTER_REJECTS PASS")
    login_once(host, port, user, password, oracle)
    print("SECOND_LOGIN PASS")
    print("SSHD VAX PARAMIKO CASES PASS")


if __name__ == "__main__":
    main()
