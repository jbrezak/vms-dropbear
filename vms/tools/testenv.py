#!/usr/bin/env python3
"""The virtualenv for the Paramiko tests: vms/test/.venv, made on first use from vms/test/requirements.txt.

    python3 vms/tools/testenv.py        create or update it and print its interpreter

Set VAXTEST_PYTHON to use an interpreter you manage yourself.
"""
import os, subprocess, sys, venv

TEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test")
VENV = os.path.join(TEST, ".venv")
REQUIREMENTS = os.path.join(TEST, "requirements.txt")


def python():
    if os.environ.get("VAXTEST_PYTHON"):
        return os.environ["VAXTEST_PYTHON"]
    exe = os.path.join(VENV, "Scripts", "python.exe") if os.name == "nt" else os.path.join(VENV, "bin", "python3")
    stamp = os.path.join(VENV, "requirements.installed")
    wanted = open(REQUIREMENTS).read()
    if not os.path.exists(stamp) or open(stamp).read() != wanted:
        print("-- preparing the test virtualenv in " + VENV, flush=True)
        if not os.path.exists(exe):
            venv.create(VENV, with_pip=True)
        subprocess.run([exe, "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r", REQUIREMENTS], check=True)
        with open(stamp, "w") as f:
            f.write(wanted)
    return exe


def has_sntrup():
    """True if the test interpreter can do sntrup761 (liboqs)."""
    probe = "import oqs; oqs.KeyEncapsulation('sntrup761')"
    try:
        return subprocess.run([python(), "-c", probe], capture_output=True, stdin=subprocess.DEVNULL, timeout=60).returncode == 0
    except subprocess.TimeoutExpired:
        return False


if __name__ == "__main__":
    print(python())
