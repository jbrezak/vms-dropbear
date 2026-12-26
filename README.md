# Dropbear for OpenVMS VAX

> **Contains agentic created code. If this isn't for you, look elsewhere. Use at your own risk.**
>
> Most of this port was written by an AI coding agent (Claude Code) and has not been independently audited. It makes no promise that it
> is correct, secure or fit for any purpose. It has been tested on **OpenVMS VAX V7.3 with TCP/IP Services V5.1 only**, and only against
> OpenSSH (macOS) and Paramiko as peers. **Do not use it alongside another SSH implementation on the same system**, see
> [Name clashes](#name-clashes).

An SSH server, client and key tool for **OpenVMS VAX V7.3** (DEC C V6.4, TCP/IP Services V5.1), built on
[Dropbear](https://github.com/mkj/dropbear) 2026.95. It was tried against OpenSSH and Paramiko and logs people in as real VMS users.

**This is experimental, unaudited software.** Read [vms/doc/security.md](vms/doc/security.md) before exposing it to anyone. It has been
run on one system, an emulated VAX 8650 under SIMH.

This repository is a downstream fork for VMS. It is not part of Dropbear, and these changes are not to be submitted upstream:
Dropbear does not accept contributions written with LLMs, and most of this port was.

## What you get

| Image | What it is |
| --- | --- |
| `SSHD.EXE` (built as `DROPBEAR_SSHD.EXE`) | the server, run by the TCP/IP Services auxiliary server, one process per connection |
| `SSH.EXE` | the client; DCL command `SSH` |
| `SSHKEYGEN.EXE` | keys, fingerprints and entropy files; DCL command `SSHKEYGEN` |

**Server:** `scp -O` (RMS-aware: text and binary files, `-r`, wildcards); password (SYSUAF) and Ed25519 public-key login without a second VMS login prompt; interactive shell with the client's
terminal type and window size; remote commands (`ssh host command`) with exit status; X11 forwarding to DECwindows programs;
failed-login lockout; rekeying.

**Client:** password and public-key login, OpenSSH-format Ed25519 keys and `known_hosts`, a per-user config file, remote commands,
X11 forwarding.

**Algorithms** (everything else is compiled out):

| Role | Algorithms |
| --- | --- |
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (and `@openssh.com`), `curve25519-sha256` |
| Host and user keys | `ssh-ed25519` |
| Cipher | `chacha20-poly1305@openssh.com` |

**Not supported:** `sftp` (use `scp -O`; no `scp` client on VMS yet), port forwarding, agent forwarding, RSA/ECDSA/DSA keys, AES, compression, more than one session
per connection, standard input for remote commands, DECnet X11 displays. The VMS client has further limits: see "Known limits" in [vms/RELEASE_NOTES.md](vms/RELEASE_NOTES.md).

## Documentation

| Document | For |
| --- | --- |
| [vms/doc/install.md](vms/doc/install.md) | system managers: installing and running the server and client |
| [vms/doc/usage.md](vms/doc/usage.md) | users: connecting to and from the VAX |
| [vms/doc/developing.md](vms/doc/developing.md) | developers: layout, building, testing, merging upstream |
| [vms/doc/security.md](vms/doc/security.md) | what protects the system, and what does not |
| [vms/doc/authentication.md](vms/doc/authentication.md) | how login without source for LOGINOUT was worked out |
| [vms/RELEASE_NOTES.md](vms/RELEASE_NOTES.md) | what each release of the VMS port contains |
| [vms/PROVENANCE.md](vms/PROVENANCE.md) | where the code came from |

## Quick start

On the VAX, with the source tree in `VSCODE$ROOT:[DROPBEAR-VMS]`:

```
$ SET DEFAULT VSCODE$ROOT:[DROPBEAR-VMS]
$ MMS
```

Then follow [vms/doc/install.md](vms/doc/install.md).

## Name clashes

The port uses these names on a VMS system. Do not install it on a system that already has another SSH product (HP/VSI TCP/IP Services
SSH, the DECUS or other third-party servers and clients): the names below can collide, and the installers do not check. The HP/VSI
product uses the `TCPIP$SSH` prefix too, so a newer TCP/IP Services release is the likeliest to clash.

| Kind | Names used here |
| --- | --- |
| Account and its directory | `TCPIP$SSH`, `[TCPIP$SSHD]`, `[TCPIP$SSHD_TEST]` |
| TCP/IP Services services | `SSHD`, `SSH_TEST` (test only) |
| Images | `SYS$SYSTEM:SSH.EXE`, `SSHKEYGEN.EXE`, `SSH_SCP.EXE`, `SSH_SCP_TEST.EXE`; the server image `SSHD.EXE` in its directory |
| DCL commands and help | the verbs `SSH` and `SSHKEYGEN` (written into `DCLTABLES.EXE`), their entries in `HELPLIB` |
| Procedures | `SSHD_INSTALL.COM`, `SSHD_RUN.COM`, `SSH_CLIENT_INSTALL.COM`, `SSH_LOGIN.COM`, `SSH_X11_SETUP.COM` |
| Logical names | `SSH_DIR`, `SSHD_BANNER`, `SSHD_SCP_IMAGE` and other `SSHD_*` settings |
| Name tables | `SSH$FAIL` (failed-login records), `SSH$X11` (X11 forwarding) |
| Per-user files | `SSH_DIR:` (`[.SSH]` under the login directory): `AUTHORIZED_KEYS`, `KNOWN_HOSTS`, `ID_ED25519`, config |

## Licence

Dropbear's [LICENSE](LICENSE) covers the upstream code. Parts of the port adapt other work: see [vms/PROVENANCE.md](vms/PROVENANCE.md)
and `vms/licenses/`. The new VMS code is under the same licence as Dropbear (see the top of `LICENSE`).

`CHANGES` and `manpages/` are upstream's, for the Unix programs; they are kept because upstream's build and release scripts use them.
