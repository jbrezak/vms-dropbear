# Developing: layout, build and test

## Layout

| Path | Contents |
| --- | --- |
| `src/` | upstream Dropbear; VMS changes are inside `__VMS` guards |
| `vms/*.c` | the platform layer: sessions, authentication, terminals, X11, event-flag I/O, client |
| `vms/include/` | hand-written `config.h`, `localoptions.h` and shim headers |
| `vms/sshd/` | entropy, pseudo-terminal (PTD) support, `sshkeygen` |
| `vms/crypto/` | 32-bit cryptography ([README](../crypto/README.md)) |
| `vms/*.COM`, `*.CLD`, `*.HLP` | installers, DCL commands and help |
| `vms/test/`, `vms/tools/` | tests and the tools that drive the VAX from another computer |
| `vms/vms.build.json` | the build model |
| `descrip.mms`, `vms/mms/` | MMS description generated from the model |

## What you need

- **The VAX:** OpenVMS VAX V7.3, DEC C V6.4, MMS, TCP/IP Services V5.1 with telnet and FTP enabled, and a `VSCODE$ROOT` logical name
  (concealed) for the project area, for example `DEFINE/SYSTEM/EXEC/TRANSLATION=CONCEALED VSCODE$ROOT DUA1:[VSCODE.]`.
- **A VMS account for development:** an ordinary user with `NETMBX` and `TMPMBX` that can write under `VSCODE$ROOT`.
- **Your computer (optional):** Python 3.8 or later and OpenSSH. You can instead copy the tree to the VAX yourself and use MMS there.

Telnet and FTP send passwords in clear. Use a development account with no privileges, on a network you trust.

Give the tools the account through a netrc file, kept outside the repository and readable only by you:

```
machine vax.example login builder password <password>
```

```sh
export VAX_NETRC=$HOME/.netrc-vax
export VAX_HOST=vax.example          # required
```

## Build

### On the VAX

Put the tree on the VAX (from your computer; it creates the directories and sends only what differs):

```sh
python3 vms/tools/vaxsync.py
```

Then on the VAX:

```
$ SET DEFAULT VSCODE$ROOT:[DROPBEAR-VMS]
$ MMS
```

This builds everything; a full build ends with `Dropbear for VMS: build complete`.

### From your computer

```sh
python3 vms/tools/vaxbuild.py                       # upload, build and run the known-answer tests
python3 vms/tools/vaxbuild.py --no-tests dropbear_sshd
python3 vms/tools/vaxrun.py 'SHOW DEFAULT'          # any DCL command
python3 vms/tools/vaxput.py src/buffer.c            # send one file
```

Targets: `libtomcrypt`, `dropbear_core`, `dropbear_sshd`, `dropbear_ssh`, `sshkeygen`, `crypto_kat`, `dropbear_shim_kat` and four
`crypto_*perf` timing programs.

### Changing the build

Edit `vms/vms.build.json`, then regenerate the MMS files and commit both:

```sh
python3 vms/tools/gendescrip.py
```

### Traps

- **MMS does not track header files.** After changing a header, and above all a structure, delete the objects
  (`DELETE VSCODE$ROOT:[DROPBEAR-VMS...]MMS_*.OBJ;*`) or use `vaxbuild.py --clean`. Stale objects crash at run time.
- **Keep text files under about 60 KB:** the VAX FTP server drops bytes in larger ASCII uploads. `vaxput.py` verifies each upload.
- **The command files name `VSCODE$ROOT:[DROPBEAR-VMS]`.** `VAX_ROOT` moves the upload and build elsewhere, but the installers and
  test procedures still point at the default.
- **DEC C resolves `"dir/file.h"` against the source file's directory**, not the including header's. Use a bare name with
  `/INCLUDE_DIRECTORY`, or a `"../..."` path from the source file.
- **A wrong VAX clock** (an emulator can run fast) makes MMS skip or repeat work and changes every timeout.

## Test

### Known-answer tests

`vaxbuild.py crypto_kat dropbear_shim_kat` runs them on the VAX; `vaxbuild.py vms_rmsfile_test` tests the file layer. For the primitives on your computer, see the
[crypto README](../crypto/README.md).

### Interoperability tests

Build first, then, from your computer:

```sh
python3 vms/tools/vaxtest.py                        # everything, about 20 minutes
python3 vms/tools/vaxtest.py term-vt100 term-resize # named cases
VAXTEST_VERBOSE=1 python3 vms/tools/vaxtest.py ...  # show both ends
```

Each case starts a one-connection test server on the VAX (`@TEST_DBEAR.COM`, port 2223, public lab keys), drives it with OpenSSH or
Paramiko, and checks both sides. The first run creates `vms/test/.venv` from `vms/test/requirements.txt` (needs network access).
The sntrup761 Paramiko case is skipped without `liboqs`. No case needs a VMS password.

Run one suite at a time: they share the port and the files.

### The installed service

The suite does not cover login with a password or key, X11 windows or the installed service. Before promoting a build:

1. Copy it to `SYS$SYSDEVICE:[TCPIP$SSHD_TEST]SSHD.EXE` and connect to port 2224.
2. Check password and key login, a wrong password, `ssh host "SHOW TIME"` and `ssh host "EXIT 2"` (status 2), an interactive
   session with resize and `LOGOUT`, and `ssh -Y` with `RUN SYS$SYSTEM:DECW$CLOCK`.
3. Check that an idle session uses no CPU and does no I/O (`SHOW SYSTEM`).
4. Look in `[TCPIP$SSHD_TEST.LOG]` for errors.

Only then copy it to `[TCPIP$SSHD]` ([install.md](install.md)).

### Test-only switches

Process logicals read by the server, used by the test procedure: `SSHD_TEST_ANON_PTY`, `SSHD_TEST_LOGINOUT` and `SSHD_ALLOW_NONE`
(accept clients **without authentication**: never set on a service), `SSHD_REKEY_BYTES`, `SSHD_REKEY_SECONDS`. `DBEAR_IO_TRACE` and
`SSHD_X11_TRACE` print traces.

## Writing code for this port

- Keep changes to `src/` minimal and inside `#ifdef __VMS` or `#ifndef __VMS`. New code belongs in `vms/`. See what differs:

  ```sh
  git diff upstream/main...HEAD -- src
  ```

- DEC C V6.4: C89, no `long long`, external names are limited to 31 characters.
- The session loop sleeps on event flags (`vms_select` in `vms/vms_io.c`). Do not add polling.
- Code taken or adapted from elsewhere goes into [PROVENANCE.md](../PROVENANCE.md) in the same commit.

## Taking upstream changes

```sh
git remote add upstream https://github.com/mkj/dropbear.git      # once
git fetch upstream
git merge upstream/main
```

Then:

1. Upstream documentation files this fork removed may show as conflicts: keep them removed (`git rm`).
2. Check new upstream source files against `vms/core-files.txt` and `vms/vms.build.json`; regenerate the MMS files if the list changes.
3. Check that `vms/include/config.h` and `localoptions.h` cover new options.
4. Clean build on the VAX, run the whole test suite, then the service checks above.

## GitHub workflows

This repository has no CI workflows. Upstream's need a Unix runner and test the Unix build, none of them builds or tests the VMS code, and the
VMS tests need a VAX running OpenVMS (see Building and testing). If you take upstream changes, run upstream's own tests in a clone of Dropbear.

`test/test_dropbear.py` differs from upstream in one way: it reads the server's log while the tests run. Unread, the log of
`test_concurrent` fills the pipe, the server blocks and the test hangs.

## Backlog

### Pasted or piped input of several lines

More than a few lines sent at once overrun the terminal's type-ahead buffer (`SYSTEM-W-DATAOVERUN`, seen after four short lines). The
likely cause is that `can_accept()` in `vms_chansession.c` allows another 64 bytes each time a read starts, while a read takes only one
line, so unread input piles up.

### Window-size changes from the VMS client

The client sends the terminal size once, in `pty-req`. The server applies `window-change`; the VMS client never sends it. Work so far is
in a local `git stash` ("WIP: VMS client window-size changes"), which compares the size after each terminal read and includes
`vms/test/client_winsize_openssh.py`. It works when the user types, and misses a resize while the session is idle.

Measured on V7.3:

- There is no AST or event flag for a change of terminal characteristics. `PTD$SET_EVENT_NOTIFICATION` (`PTD$C_CHAR_CHANGED`) is for
  the program that controls the terminal; on the program's own terminal channel it returns `SS$_IVCHAN`.
- While a terminal read is pending the change is held back: `F$GETDVI` keeps showing the old size. A timer that only looks sees nothing.
- A read with `IO$M_TIMED` (3 seconds, nothing typed) ends with `SS$_TIMEOUT` and the new size is then visible.

Open choice: make the client's terminal read time out every few seconds (a periodic wake while a remote terminal session is open), or
accept that a resize is passed on only at the next keystroke. The CPU cost of the timed read has not been measured. A test must resize
without typing.

Elsewhere: the DECUS SSH/1 server's source notes the same wait for pending reads; the FISH client reads the size only at startup; the
RSX-11M terminal driver has no event for it either.

