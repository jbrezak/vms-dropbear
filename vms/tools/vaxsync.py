#!/usr/bin/env python3
"""Put everything needed to build, test and install on the VAX, creating the directories.

    VAX_NETRC=... vms/tools/vaxsync.py            upload what differs (safe to repeat)
    VAX_NETRC=... vms/tools/vaxsync.py -n         list what would be sent

The files go under VSCODE$ROOT:[<VAX_ROOT>] (default DROPBEAR-VMS): every source and header in vms/vms.build.json, the
MMS descriptions, the DCL command, help and command-definition files, and the public lab test seeds.  Then on the VAX:
    $ SET DEFAULT VSCODE$ROOT:[DROPBEAR-VMS]
    $ MMS
"""
import glob, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def files():
    with open(os.path.join(ROOT, "vms", "vms.build.json")) as f:
        model = json.load(f)
    names = [n for t in model["targets"] for n in t["sources"] + t.get("includeFiles", [])]
    for pattern in ("descrip.mms", "vms/mms/*.mms", "vms/*.COM", "vms/*.CLD", "vms/*.HLP", "vms/sshd/*.HEX",
                    "vms/sshd/TEST_*"):
        names += sorted(os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, pattern)))
    return list(dict.fromkeys(names))


def main(argv):
    os.chdir(ROOT)
    names = files()
    if "-n" in argv:
        print("\n".join(names))
        return 0
    top = os.environ.get("VAX_ROOT", "DROPBEAR-VMS")
    dirs = sorted({".".join([top] + os.path.dirname(n).upper().split("/")).rstrip(".") for n in names})
    subprocess.run([sys.executable, "vms/tools/vaxrun.py", "-t", "300"]
                   + ["CREATE/DIRECTORY VSCODE$ROOT:[%s]" % d for d in dirs], check=True, stdout=subprocess.DEVNULL)
    return subprocess.run([sys.executable, "vms/tools/vaxput.py"] + names).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
