#!/usr/bin/env python3
"""Build and test vms.build.json targets on the VAX, as VMS Tools does.

    VAX_NETRC=... vms/tools/vaxbuild.py [--clean] [--no-tests] [target ...]   (default: all)

For each target: generate its MMS description with vms/tools/mmsgen.py, upload the
sources/headers/description by FTP (vms/tools/vaxput.py), run MMS on the VAX in
VSCODE$ROOT:[DROPBEAR-VMS], then run the model's tests in the target's remoteRoot and check
each test's `expect` string appears in its output. Exit 0 = everything built and every test passed.
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "vms", "tools"))
os.chdir(ROOT)
RROOT = os.environ.get("VAX_ROOT", "DROPBEAR-VMS")   # remote project directory under VSCODE$ROOT:[]
BLOCKING = ("SSHD_PROBE.EXE", "SOCK_QIO_PROBE.EXE")   # one-shot listeners that wait for a client on the Mac
BUILD_TIMEOUT = int(os.environ.get("VAX_BUILD_TIMEOUT", "1200"))

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def vax(commands, timeout=600):
    r = run([sys.executable, "vms/tools/vaxrun.py", "-t", str(timeout)] + commands, timeout=timeout + 120)
    output = r.stdout + r.stderr
    if r.returncode:
        raise RuntimeError("vaxrun failed (status %d):\n%s" % (r.returncode, output[-2000:]))
    return output

def vms_dir(root):
    """'[.SRC]' -> 'VSCODE$ROOT:[DROPBEAR-VMS.SRC]'; '' -> 'VSCODE$ROOT:[DROPBEAR-VMS]'."""
    return "VSCODE$ROOT:[%s%s]" % (RROOT, root[1:-1] if root else "")

def main(argv):
    clean = "--clean" in argv
    tests = "--no-tests" not in argv
    names = [a for a in argv if not a.startswith("--")]
    model = json.load(open("vms/vms.build.json"))
    by_name = {t["name"]: t for t in model["targets"]}
    targets = names or [t["name"] for t in model["targets"]]
    failed = 0

    if clean:
        cmds = []
        for d in sorted({t.get("remoteRoot", "") for t in model["targets"]}):
            for pat in ("MMS_*.OBJ;*", "*.EXE;*", "*.OLB;*", "*.OPT;*"):
                cmds.append("DELETE/NOCONFIRM/NOLOG %s%s" % (vms_dir(d), pat))
        print("-- clean")
        vax(cmds, 120)

    for name in targets:
        t = by_name.get(name)
        if not t:
            print("unknown target", name); failed += 1; continue
        print("== %s" % name)
        r = run([sys.executable, "vms/tools/mmsgen.py", "--target", name])
        if r.returncode: print(r.stdout, r.stderr); failed += 1; continue
        mms = "%s.mms" % name.lower()
        files, deps = [], [t]
        for d in t.get("dependsOn", []): deps.append(by_name[d])
        for u in deps:
            files += u["sources"] + u.get("includeFiles", [])
        files = [f for f in dict.fromkeys(files) if os.path.exists(f)]
        dirs = sorted({os.path.dirname(f) for f in files if os.path.dirname(f)})
        vax(["CREATE/DIRECTORY VSCODE$ROOT:[%s.%s]" % (RROOT, d.upper().replace("/", ".")) for d in dirs], 120)
        r = run([sys.executable, "vms/tools/vaxput.py"] + files)
        if r.returncode: print(r.stdout[-500:], r.stderr); failed += 1; continue
        # MMS description goes to the project root.
        # The VAX FTP server corrupts ASCII uploads above ~64 KB, so the generated
        # description is split at rule boundaries into small .INCLUDE parts.
        text = open(mms).read()
        os.remove(mms)
        parts, cur = [], ""
        for rule in text.split("\n\n"):
            if cur and len(cur) + len(rule) > 40000:
                parts.append(cur); cur = ""
            cur += rule + "\n\n"
        parts.append(cur)
        names = []
        for i, body in enumerate(parts):
            pn = "%s_%d.MMS" % (name.lower(), i + 1)
            open(pn, "w").write(body.replace("%s.MMS" % name.upper(), "%s.MMS" % name.upper()))
            names.append(pn)
        open(mms, "w").write("".join(".INCLUDE %s\n" % n.upper() for n in names))
        r = run([sys.executable, "vms/tools/vaxput.py"] + names + [mms])
        for n in names + [mms]: os.remove(n)
        if r.returncode: print(r.stderr); failed += 1; continue
        # Build the explicit artifact: the generated ALL rule has no actions, so
        # MMS reports %MMS-F-GWKNOACTS if asked to "update ALL".
        suffix = ".OLB" if t.get("type", "executable").lower() == "olb" else ".EXE"
        output_name = t.get("outputName", name).upper()
        if not output_name.endswith(suffix):
            output_name += suffix
        artifact = t.get("remoteRoot", "").upper() + output_name
        print("   MMS build (timeout %d s)" % BUILD_TIMEOUT, flush=True)
        out = vax(["SET DEFAULT " + vms_dir(""), "MMS%s/DESCRIPTION=%s %s" % (os.environ.get("VAX_MMS_QUAL", ""), mms.upper(), artifact)], BUILD_TIMEOUT)
        errs = [l for l in out.splitlines() if re.search(r"%\w+-[EF]-|%CC-W-|-W-", l) and "MMS-I" not in l]
        if errs:
            print("\n".join(out.splitlines()[-30:])); failed += 1; print("FAIL build %s" % name); continue
        print("   built")
        if not tests: continue
        for test in t.get("tests", []):
            if any(b in test["command"].upper() for b in BLOCKING):
                print("   skip %-28s (waits for a Mac client: test/sshd_vax_*.py)" % test["name"]); continue
            root = vms_dir(t.get("remoteRoot", ""))
            out = vax(["SET DEFAULT " + root, test["command"]], int(test.get("timeoutMs", 60000) / 1000))
            ok = test["expect"] in out
            print("   %s %s" % ("PASS" if ok else "FAIL", test["name"]))
            if not ok:
                print("\n".join(out.splitlines()[-15:])); failed += 1
    print("VAX BUILD+TEST PASS" if not failed else "VAX BUILD+TEST FAIL (%d)" % failed)
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
