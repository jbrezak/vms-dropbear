#!/usr/bin/env python3
"""Run DCL commands on the VAX over telnet and print the output.

    VAX_NETRC=~/path/netrc vms/tools/vaxrun.py 'SHOW DEFAULT' 'DIRECTORY [.SRC]'
    vms/tools/vaxrun.py -t 600 'MMS/DESCRIPTION=X.MMS'      (per-command timeout, s)

Arguments starting with ">" after a command are raw replies to its interactive
prompt (e.g. PRODUCT PACKAGE / PRODUCT INSTALL ask "%PCSI-I-CONFIRM, Do you
want to continue? [YES]"): the driver watches for a trailing "[...]" style
prompt and writes the reply, then keeps waiting for the DCL $ prompt.

Host: VAX_HOST (required). Credentials: the `machine HOST login U
password P` line of the netrc file named by VAX_NETRC, else ~/.netrc. Nothing
secret is stored in the repo. Each command runs in one login session, in order;
the session's default directory starts at the account's login directory, so
commands that need VSCODE$ROOT:[DROPBEAR-VMS] should begin with SET DEFAULT.
Python 3.8 or later, standard library only.
"""
import netrc, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from telnet_lite import Telnet

# OpenVMS may leave only a carriage return before the prompt after a long
# command or a display list. Accept either line terminator.
PROMPT = re.compile(rb"[\r\n]\$ $")
BRACKET = re.compile(rb"\[[A-Z/][A-Z/ ]*\][ ]*$")   # interactive yes/no prompt tail

def creds(host):
    path = os.environ.get("VAX_NETRC") or os.path.expanduser("~/.netrc")
    auth = netrc.netrc(path).authenticators(host)
    if not auth:
        sys.exit(f"no netrc entry for {host} in {path}")
    return auth[0], auth[2]

def main(argv):
    timeout = 120
    if argv[:1] == ["-t"]:
        timeout, argv = int(argv[1]), argv[2:]
    host = (os.environ.get("VAX_HOST") or sys.exit("set VAX_HOST to the VAX host name"))
    user, password = creds(host)
    tn = Telnet(host, 23, 30)
    def until(pats, t):
        i, m, data = tn.expect(pats, t)
        return i, data.decode("latin-1", "replace")
    out = []
    i, data = until([re.compile(rb"[Uu]sername: ?$")], 30)
    if i < 0: sys.exit("no Username: prompt:\n" + data)
    tn.write(user.encode() + b"\r")
    i, data = until([re.compile(rb"[Pp]assword: ?$")], 30)
    if i < 0: sys.exit("no Password: prompt:\n" + data)
    tn.write(password.encode() + b"\r")
    i, data = until([PROMPT], 60)
    if i < 0: sys.exit("login did not reach a $ prompt:\n" + data[-400:])
    # MMS, SHOW SYSTEM, and other verbose commands pause for terminal input
    # at the configured page length. A scripted telnet client cannot answer
    # that prompt, so disable paging for this login session.
    tn.write(b"SET TERMINAL/PAGE=0\r")
    page_i, _match, page_reply = tn.expect([PROMPT], 15)
    if page_i < 0:
        sys.exit("could not disable terminal paging:\n" + page_reply.decode("latin-1", "replace")[-400:])
    banner = data
    rc = 0
    idx = 0
    while idx < len(argv):
        cmd = argv[idx]; idx += 1
        replies = []
        while idx < len(argv) and argv[idx].startswith(">"):
            replies.append(argv[idx][1:]); idx += 1
        tn.write(cmd.encode() + b"\r")
        # Stream output as it arrives (a long-running command such as a test
        # listener must show its log lines before it finishes).
        buf, end, done = b"", time.time() + timeout, False
        while time.time() < end:
            hit, _match, chunk = tn.expect([PROMPT], 1)
            if chunk:
                buf += chunk
                sys.stdout.write(chunk.decode("latin-1", "replace").replace("\r", ""))
                sys.stdout.flush()
            if hit >= 0:
                done = True
                break
            if replies and BRACKET.search(buf):
                tn.write(replies.pop(0).encode() + b"\r")
        out.append(buf)
        if not done:
            print(f"\n*** timeout ({timeout}s) waiting for prompt after: {cmd}", file=sys.stderr)
            rc = 1
            break
    tn.write(b"LOGOUT\r")
    try: tn.read_until(b"logged out", 10)
    except EOFError: pass
    tn.close()
    return rc

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
