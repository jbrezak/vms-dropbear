#!/usr/bin/env python3
"""Run the sshd tests that need a Mac-side client against the VAX one-shot listener.

    VAX_NETRC=... vms/tools/vaxtest.py [case ...]        (default: all non-password cases)

For each case: start the VAX listener (@TEST_*.COM over telnet, port 2223), wait for
"listening", run the Mac client script, wait for the listener to finish and require
(a) the client exit status 0 and (b) the model's `expect` text in the VAX output.
Password-prompting scripts (LOGINOUT with a real password, ssh_test service on
port 2224) are not included.  The Paramiko scripts run in the virtualenv that vms/tools/testenv.py
makes.
"""
import os, subprocess, sys, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
HOST = (os.environ.get("VAX_HOST") or sys.exit("set VAX_HOST to the VAX host name"))
RROOT = os.environ.get("VAX_ROOT", "DROPBEAR-VMS")
PY = sys.executable
sys.path.insert(0, os.path.join(ROOT, "vms", "tools"))
import testenv
PARAMIKO = testenv.python()          # vms/test/.venv, created on first use; VAXTEST_PYTHON overrides
SSHD_DIR = "VSCODE$ROOT:[%s.VMS.SSHD]" % RROOT
TEST_DIR = "VSCODE$ROOT:[%s.VMS.TEST]" % RROOT

# name, VAX command, client argv, text expected in the VAX output, timeout (s)
CASES = [
    ("dropbear-engine-paramiko", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_paramiko.py", HOST, "2223"],
     "Auth 'none' accepted", 300),
    ("dropbear-engine-openssh-mlkem", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/dropbear_engine_openssh.py", HOST, "2223"],
     "Auth 'none' accepted", 300),
    ("dropbear-engine-openssh-curve25519", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/dropbear_engine_openssh.py", HOST, "2223", "curve25519-sha256"],
     "Auth 'none' accepted", 300),
    ("dropbear-engine-openssh-sntrup", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/dropbear_engine_openssh.py", HOST, "2223", "sntrup761x25519-sha512@openssh.com"],
     "Auth 'none' accepted", 300),
    ("dropbear-engine-openssh-sntrup-rfc", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/dropbear_engine_openssh.py", HOST, "2223", "sntrup761x25519-sha512"],
     "Auth 'none' accepted", 300),
    ("dropbear-anon-pty-openssh", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/sshd_vax_anon_pty_openssh.py", HOST, "2223"],
     "anonymous session closed", 300),
    ("dropbear-anon-rekey-paramiko", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/sshd_vax_paramiko_rekey.py", HOST, "2223", "--anon"],
     "anonymous session closed", 600),
    ("dropbear-anon-rekey-paramiko-sntrup", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/sshd_vax_paramiko_rekey.py", HOST, "2223", "--anon", "--kex", "sntrup761x25519-sha512@openssh.com"],
     "anonymous session closed", 600),
    ("dropbear-anon-perf-event", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/sshd_vax_anon_perf.py", HOST, "2223", "dropbear", "60"],
     "anonymous session closed", 600),
    ("dropbear-loginout-prompt-openssh", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM LOGINOUT" % RROOT,
     [PY, "vms/test/sshd_vax_loginout_prompt_openssh.py", HOST, "2223"],
     "LOGINOUT session closed", 300),
    ("dropbear-case-no-pty-shell", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "no-pty-shell"],
     "Exit", 300),
    ("dropbear-case-bad-tag", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "bad-tag"],
     "Exit", 300),
    ("dropbear-case-bad-length", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "bad-length"],
     "Exit", 300),
    ("dropbear-case-unimplemented", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "unimplemented"],
     "Exit", 300),
    ("dropbear-case-ignore-debug", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "ignore-debug"],
     "Exit", 300),
    ("dropbear-case-second-channel", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "second-channel"],
     "Exit", 300),
    ("dropbear-case-pre-auth-timeout", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_engine_cases.py", HOST, "2223", "pre-auth-timeout"],
     "", 480),
    ("dropbear-disconnect-bad-tag", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "bad-tag"],
     "", 300),
    ("dropbear-disconnect-bad-length", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "bad-length"],
     "", 300),
    ("dropbear-disconnect-kex-no-match", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "kex-no-match"],
     "", 300),
    ("dropbear-disconnect-before-auth", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "before-auth"],
     "", 300),
    ("dropbear-disconnect-bad-version", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "bad-version"],
     "", 300),
    ("dropbear-disconnect-clean-close", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_disconnect_cases.py", HOST, "2223", "clean-close"],
     "", 300),
    ("dropbear-rekey-limit-bytes", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM ANON 65536" % RROOT,
     [PARAMIKO, "vms/test/dropbear_rekey_limits.py", HOST, "2223", "bytes", "65536"],
     "rekey after 65536 bytes", 600),
    ("dropbear-rekey-limit-seconds", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM ANON \"\" 10" % RROOT,
     [PARAMIKO, "vms/test/dropbear_rekey_limits.py", HOST, "2223", "seconds", "10"],
     "rekey after 10 seconds", 300),
    ("dropbear-rekey-throttle-trips", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM ANON \"\" \"\" 4 60" % RROOT,
     [PARAMIKO, "vms/test/dropbear_rekey_throttle.py", HOST, "2223", "trips"],
     "", 600),
    ("dropbear-rekey-throttle-slides", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM ANON \"\" \"\" 2 60" % RROOT,
     [PARAMIKO, "vms/test/dropbear_rekey_throttle.py", HOST, "2223", "slides", "60"],
     "", 600),
    ("timing-dropbear-curve25519", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/kex_timing_openssh.py", HOST, "2223", "curve25519-sha256", "dropbear"],
     "", 300),
    ("timing-dropbear-mlkem768x25519", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/kex_timing_openssh.py", HOST, "2223", "mlkem768x25519-sha256", "dropbear"],
     "", 300),
    ("timing-dropbear-sntrup761x25519", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PY, "vms/test/kex_timing_openssh.py", HOST, "2223", "sntrup761x25519-sha512@openssh.com", "dropbear"],
     "", 300),
    ("probe-term-dropbear", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/term_probe.py", HOST, "2223", "xterm-256color", "100", "40"],
     "", 300),
    ("probe-term-types-dropbear", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/term_types_probe.py", HOST, "2223"],
     "", 300),
    ("probe-term-color-dropbear", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/term_color_probe.py", HOST, "2223"],
     "", 300),
    ("term-alacritty", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "alacritty"],
     "pty-req TERM", 300),
    ("term-bad-pty-req", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "bad-pty-req"],
     "malformed pty-req", 300),
    ("term-clamp", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "clamp"],
     "pty-req TERM", 300),
    ("term-dont-fight", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "dont-fight"],
     "pty-req TERM", 300),
    ("term-dumb", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "dumb"],
     "pty-req TERM", 300),
    ("term-echo-off", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "echo-off"],
     "pty-req TERM", 300),
    ("term-kitty", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "kitty"],
     "pty-req TERM", 300),
    ("term-linux", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "linux"],
     "pty-req TERM", 300),
    ("term-modes-long", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "modes-long"],
     "pty-req TERM", 300),
    ("term-resize", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "resize"],
     "pty-req TERM", 300),
    ("term-resize-before-shell", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "resize-before-shell"],
     "pty-req TERM", 300),
    ("term-resize-storm", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "resize-storm"],
     "pty-req TERM", 300),
    ("term-screen", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "screen"],
     "pty-req TERM", 300),
    ("term-tmux", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "tmux"],
     "pty-req TERM", 300),
    ("term-unknown", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "unknown"],
     "pty-req TERM", 300),
    ("term-vt100", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "vt100"],
     "pty-req TERM", 300),
    ("term-vt320", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "vt320"],
     "pty-req TERM", 300),
    ("term-vt420", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "vt420"],
     "pty-req TERM", 300),
    ("term-vt520", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "vt520"],
     "pty-req TERM", 300),
    ("term-xterm", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "xterm"],
     "pty-req TERM", 300),
    ("term-xterm256", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "xterm256"],
     "pty-req TERM", 300),
    ("term-zero-size", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "zero-size"],
     "pty-req TERM", 300),
    ("term-loginout-resize", "@VSCODE$ROOT:[%s.VMS]TEST_DBEAR.COM LOGINOUT" % RROOT,
     [PARAMIKO, "vms/test/dropbear_term_cases.py", HOST, "2223", "loginout-resize"],
     "terminal size is now 120x50", 300),
]

def run_case(name, vcmd, client, expect, timeout):
    # The listener's output goes to a file that is polled: reading it through a pipe
    # showed no output from the VAX session in practice, a file does.
    import tempfile
    log = tempfile.NamedTemporaryFile("w+", suffix=".vax.log", delete=False)
    srv = subprocess.Popen(
        [PY, "-u", "vms/tools/vaxrun.py", "-t", str(timeout), "SET DEFAULT " + (TEST_DIR if "SOCK_QIO" in vcmd else SSHD_DIR), vcmd],
        stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    def text():
        with open(log.name, errors="replace") as f: return f.read()
    deadline = time.time() + 90
    while "listening" not in text():
        if time.time() > deadline or srv.poll() is not None:
            srv.kill(); return False, "listener did not start:\n" + text()[-800:]
        time.sleep(1)
    time.sleep(1)
    try:
        c = subprocess.run(client, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        srv.kill(); return False, "client timed out\n" + text()[-800:]
    try:
        srv.wait(timeout=90)
    except subprocess.TimeoutExpired:
        srv.kill()
    out = text()
    os.unlink(log.name)
    ok = c.returncode == 0 and expect in out
    if os.environ.get("VAXTEST_VERBOSE"):
        print("--- client output ---\n" + (c.stdout + c.stderr)[-3000:])
        print("--- VAX output ---\n" + out[-2000:])
    detail = "" if ok else "client rc=%d\n%s\n--- VAX ---\n%s" % (
        c.returncode, (c.stdout + c.stderr)[-1500:], out[-1500:])
    return ok, detail

def main(argv):
    names = argv or [c[0] for c in CASES]
    failed = skipped = 0
    for case in CASES:
        if case[0] not in names: continue
        if "paramiko-sntrup" in case[0] and not testenv.has_sntrup():
            print("SKIP %-34s (needs liboqs: see vms/test/requirements.txt)" % case[0], flush=True)
            skipped += 1
            continue
        t0 = time.time()
        ok, detail = run_case(*case)
        print("%s %-34s (%ds)" % ("PASS" if ok else "FAIL", case[0], time.time() - t0), flush=True)
        if not ok: print(detail, flush=True); failed += 1
    print("VAX CLIENT TESTS PASS" + (" (%d skipped)" % skipped if skipped else "") if not failed else "VAX CLIENT TESTS FAIL (%d)" % failed)
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
