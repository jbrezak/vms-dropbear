# Security

**This port contains agentic created code and has not been independently reviewed. Review it before you rely on it. Use at your own risk.**

## Upstream Dropbear

The Dropbear engine (`src/`, `libtomcrypt/`, `libtommath/`) is [mkj/dropbear](https://github.com/mkj/dropbear). Its documentation, release
notes (`CHANGES`) and project page describe its security model and how to report problems in the engine itself:
<https://matt.ucc.asn.au/dropbear/dropbear.html>. Report faults that also exist in upstream Dropbear to upstream.

## What this port adds, and what needs review

All of the following is new code for OpenVMS VAX V7.3, outside upstream's review:

- **Login as a VMS user:** password check against SYSUAF (`$GETUAI`, `$HASH_PASSWORD`), public-key login without LOGINOUT, running the
  session under the user's identity (`$PERSONA_*`, `$CREPRC` without a password), hour masks, disabled and expired accounts, AUTOLOGIN refusal.
- **Privileges:** the server account holds extra privileges (see [vms/doc/security.md](vms/doc/security.md)); the scp mailbox code raises
  SYSPRV around mailbox I/O.
- **Failed-login handling:** reporting to VMS break-in detection (`$SCAN_INTRUSION`) and the `SSH$FAIL` name table.
- **Cryptography for a 32-bit machine:** ports of X25519, ML-KEM-768, sntrup761, ChaCha20, Poly1305 and SHA-256 (`vms/crypto/`,
  `vms/sshd/`), plus MACRO-32 kernels. They pass the known-answer tests and interoperate with OpenSSH and Paramiko; that is not an audit,
  and side channels were not studied.
- **Randomness:** VMS has no random device. The server and client keep their own ChaCha20 pool (`vms/sshd/`), ratcheted at every use and
  mixed with system counters, which are given no entropy credit. It is only as good as its first seed, so **nothing is shipped and the
  production installer makes none**: you supply the host seed and the pool, preferably from `/dev/urandom` on another machine, move them
  over an encrypted channel, install them once and erase every copy. Typed-key entropy (`SSHKEYGEN /MAKE_ENTROPY /TYPED`) is available and weaker.
  See [vms/doc/install.md](vms/doc/install.md). The fixed strings in `vms/sshd/sshd_vms_entropy.c` (such as `"ssh-vms-sysstate-v1"`) are
  **salts**: public domain-separation labels hashed in with the system counters so that different uses of the same input give different
  outputs. They carry no secret and add no entropy. The public lab files `vms/sshd/TEST_*.HEX` are for tests only, and port 22 refuses them.
- **scp:** a helper image run as the user, file and path handling (`vms/vms_scp_helper.c`, `vms/vms_rmsfile.c`), name mapping onto ODS-2.
- **X11 forwarding:** the `SSH$X11` name table and the `SYLOGIN` block that reads it.
- **Installers:** `SSHD_INSTALL.COM` and `SSH_CLIENT_INSTALL.COM` create an account, rewrite `DCLTABLES.EXE` and change the TCP/IP Services configuration.

Read [vms/doc/security.md](vms/doc/security.md) for what the design protects and what it does not. Tested on one OpenVMS VAX V7.3 system
with TCP/IP Services V5.1 only.

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository (Security tab). For something that is not sensitive, open an issue. This
is a personal project with no support commitment and no response time.
