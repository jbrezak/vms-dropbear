# Release notes: Dropbear for OpenVMS VAX

These notes cover the VMS port only. For everything else (the Unix programs, protocol, options, upstream fixes) see Dropbear's own
[CHANGES](https://github.com/mkj/dropbear/blob/master/CHANGES) and [project page](https://matt.ucc.asn.au/dropbear/dropbear.html).

**Contains agentic created code. If this isn't for you, look elsewhere. Use at your own risk.** Tested on OpenVMS VAX V7.3 with
TCP/IP Services V5.1 only. See the [README](../README.md) for the list of names the port uses (name clashes).

## What you need

**To run it**
- OpenVMS VAX V7.3, on real hardware or an emulator. It was developed and tested on an emulated VAX 8650 (SIMH) under a hobbyist licence; check the
  licence terms that apply to you.
- Compaq TCP/IP Services for OpenVMS VAX V5.1 (tested with V5.1 and V5.1-15). Other TCP/IP stacks, and other versions, are untested.
- To install the kit: an account with enough privilege to run `PRODUCT INSTALL` and `AUTHORIZE` (`SYSTEM`), and a host key seed and entropy pool made from
  good randomness (see [doc/install.md](doc/install.md)).
- No other SSH product on the same system: see the name clashes in the [README](../README.md).

**To build it from source** (on the VAX)
- Compaq C V6.4-005 for OpenVMS VAX.
- MMS V3.4 (DECset). The MMS description files are generated and checked in.
- The system's MACRO-32 assembler, for the crypto kernels.
- To use the remote build and test tools in `vms/tools/` from another machine you also need Python 3.8 or later and a telnet and FTP route to the VAX
  ([doc/developing.md](doc/developing.md)).

## V1.0.0 (not yet released)

Based on Dropbear 2026.95 plus three upstream commits (upstream commit `30af0777`, tagged `upstream-2026.95+3`).

### Server (`SSHD.EXE`, run by the TCP/IP Services auxiliary server)

- Password login against SYSUAF and Ed25519 public-key login, both without a second LOGINOUT prompt. The session runs as the user.
- Interactive shell with the client's terminal type and window size; remote commands with their exit status; rekeying.
- X11 forwarding to DECwindows programs.
- Failed logins go to VMS break-in detection (`$SCAN_INTRUSION`); accounts with AUTOLOGIN are refused.
- `ssh-copy-id` works as a client of the server.
- `scp -O` in both directions through a helper image (`SSH_SCP.EXE`): text files are stored as STREAM_LF and anything else as FIXED 512
  with an exact length; `-r`; wildcards; VMS file specifications; names follow ODS-2 rules (`.profile` becomes `$PROFILE.`, names that
  cannot be stored are refused). New directories stay deletable by their owner. SFTP is not provided.
- The login banner is `SYS$ANNOUNCE`; the logical `SSHD_BANNER` replaces it, and `NONE` turns it off.

### Client (`SSH.EXE`) and key tool (`SSHKEYGEN.EXE`)

- DCL commands `SSH` and `SSHKEYGEN`, with online help.
- Password and public-key login, OpenSSH-format Ed25519 keys and `known_hosts`, a per-user config file, remote commands, X11 forwarding.
- `SSH/COPY_ID` installs your public key on another host (Unix-like hosts only, see below).
- Connects to numeric addresses.

### Algorithms

`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `curve25519-sha256`; `ssh-ed25519`; `chacha20-poly1305@openssh.com`. Nothing else is
built.

### Known limits of the VMS client (`SSH.EXE`)

- **Terminal size:** the size is sent once, when the session starts. VMS gives a program no event when the terminal is resized, so the client
  cannot follow a window resize. (The server does apply the size an OpenSSH client sends, see [doc/usage.md](doc/usage.md).)
- **X11 forwarding** works from a session that itself arrived through `ssh -X` or `ssh -Y` (the display is taken from `DECW$DISPLAY`, or the one
  the server recorded for the terminal), or when you name the display yourself with `SSH_X11_DISPLAY` (`host:n.s`). A display made by
  `SET DISPLAY/CREATE` in an ordinary DECwindows session is not read, and DECnet and local displays are not supported. There is no `xauth`: if the
  display needs a cookie, define `SSH_X11_COOKIE` (32 hex digits).
- **No `scp` client:** copy files to or from the VAX with `scp -O` run on another computer.
- **`SSH/COPY_ID`** sends a Unix shell command, so it works only against hosts with a POSIX shell, not against a VMS host. To install a key on
  a VMS host, run `ssh-copy-id` from another computer or append the key to `AUTHORIZED_KEYS` yourself ([doc/usage.md](doc/usage.md)).

### Known limits

No SFTP, no port or agent forwarding, no RSA/ECDSA/DSA keys, no
more than one session per connection, no standard input for remote commands. Pasting several lines at once can overrun the terminal's
type-ahead buffer. See [doc/developing.md](doc/developing.md) (backlog) and [doc/security.md](doc/security.md).

### Licence

The VMS code is under the same licence as Dropbear (see `LICENSE`). Imported parts keep their own, see [PROVENANCE.md](PROVENANCE.md).
