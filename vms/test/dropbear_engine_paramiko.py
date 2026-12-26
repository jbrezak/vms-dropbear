"""Paramiko client for the Dropbear-engine server on the VAX (dropbear_sshd).

Run with the test virtualenv (vms/tools/testenv.py):
  python3 vms/test/dropbear_engine_paramiko.py host port

Checks: Dropbear identification, the host key from the seed (derived here with the
`cryptography` library, so it does not depend on our own key code),
SSH "none" authentication (anonymous mode), two client-initiated rekeys, SSH_MSG_IGNORE
handling, that a session channel opens, and that an exec request is refused.
"""
import os
import sys

import paramiko
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_vax_loginout_paramiko import load_oracle, open_transport

SEED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sshd", "TEST_HOST_SEED.HEX")


def public_key_blob(seed_file):
    """The ssh-ed25519 public key blob of the host seed."""
    with open(seed_file) as f:
        seed = bytes.fromhex("".join(f.read().split())[:64])
    raw = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    m = paramiko.Message()
    m.add_string("ssh-ed25519")
    m.add_string(raw)
    return m.asbytes()


def main():
    host, port = sys.argv[1], int(sys.argv[2])
    want = public_key_blob(SEED)
    oracle = load_oracle()
    # the oracle's transport does the key exchange (curve25519, chacha20-poly1305) and
    # SSH "none" authentication, as for the hybrid sshd tests
    t = open_transport(host, port, oracle)
    assert t.remote_version.startswith("SSH-2.0-dropbear"), t.remote_version
    key = t.get_remote_server_key()
    assert key.get_name() == "ssh-ed25519"
    assert key.asbytes() == want, "host key does not match the seed"
    assert t.is_authenticated()
    print("HOSTKEY OK, AUTH none OK, cipher", t.local_cipher)

    for i in range(2):
        t.renegotiate_keys()
        assert t.is_active()
        t.send_ignore(40)
        print("REKEY", i + 1, "OK")

    chan = t.open_session(timeout=20)             # session channels are accepted (step E4)
    try:
        chan.exec_command("DIRECTORY")            # exec is not supported: LOGINOUT owns the login
    except paramiko.SSHException as e:
        print("EXEC REFUSED (expected):", e)
    else:
        raise AssertionError("exec request was accepted")
    chan.close()
    assert t.is_active(), "transport died after the refused channel"
    t.close()
    print("DROPBEAR ENGINE PARAMIKO PASS")


main()
