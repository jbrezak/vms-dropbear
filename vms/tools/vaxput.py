#!/usr/bin/env python3
"""Upload project files to the VAX over FTP (ASCII, ftplib), skipping unchanged ones.

    VAX_NETRC=... [VAX_ROOT=DROPBEAR-VMS] vms/tools/vaxput.py [-f] dropbear/src/buffer.c ...

dropbear/src/x.c -> VSCODE$ROOT:[<VAX_ROOT>.DROPBEAR.SRC]X.C.  Each file is
downloaded first and skipped when identical (so MMS sees unchanged timestamps),
and verified by download after the upload.  The VAX FTP server silently drops
bytes in ASCII uploads larger than about 64 KB (a line straddling the boundary
loses its start), and curl rejects those with "Uploaded unaligned file size";
the verify step catches it.  Keep uploaded text files well below 64 KB.
"""
import ftplib, netrc, os, sys

def main(argv):
    force = "-f" in argv
    files = [a for a in argv if a != "-f"]
    host = (os.environ.get("VAX_HOST") or sys.exit("set VAX_HOST to the VAX host name"))
    root = os.environ.get("VAX_ROOT", "DROPBEAR-VMS")
    auth = netrc.netrc(os.environ.get("VAX_NETRC") or os.path.expanduser("~/.netrc")).authenticators(host)

    def connect():
        ftp = ftplib.FTP(host, timeout=120)
        ftp.login(auth[0], auth[2])
        ftp.voidcmd("TYPE A")
        return ftp

    def remote_lines(ftp, path):
        out = []
        try:
            ftp.retrlines("RETR " + path, out.append)
        except ftplib.error_perm:
            return None
        return out

    ftp = connect()
    rc, cwd = 0, None
    for f in files:
        d, n = os.path.split(f)
        vdir = "VSCODE$ROOT:[%s]" % ".".join([root] + [p.upper() for p in d.split("/") if p])
        path = n.upper()
        local = open(f, "rb").read().decode("latin-1").splitlines()
        try:
            if vdir != cwd:
                ftp.cwd(vdir)
                cwd = vdir
            if not force and remote_lines(ftp, path) == local:
                continue
            for attempt in range(3):
                with open(f, "rb") as fh:
                    ftp.storlines("STOR " + path, fh)
                if remote_lines(ftp, path) == local:
                    print("put %s -> %s%s" % (f, vdir, path))
                    break
            else:
                raise RuntimeError("remote copy differs after 3 uploads")
        except Exception as e:
            print("FAILED %s: %s" % (f, e), file=sys.stderr)
            rc = 1
            try: ftp.voidcmd("NOOP")
            except Exception: ftp, cwd = connect(), None
    ftp.quit()
    return rc

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
