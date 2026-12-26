# Security

**Experimental and unaudited.** No outside review has been done. It has run on one emulated VAX.

## Login

- **Password:** checked against SYSUAF (`$GETUAI`, `$HASH_PASSWORD`). Disabled, expired-password and expired accounts are refused,
  as are accounts with a secondary password. The client sees the same failure in every case; the reason is in the server log.
- **Public key:** the user's `AUTHORIZED_KEYS`, with the same account checks.
- **`ssh-copy-id`:** for an authenticated user the server appends the keys to that file itself, as the user, creating `[.SSH]` with
  owner-only access. It accepts only `ssh-ed25519` lines without options, and refuses `CAPTIVE` and `RESTRICTED` accounts.
- **Account restrictions:** the server applies the account's remote-class hour restrictions itself, because LOGINOUT does not on this
  path. That covers `/NOREMOTE` and `/NOINTERACTIVE`, which close all those hours. `AUTOLOGIN` accounts are refused.
- The session is then started with LOGINOUT in "no password" mode as the authenticated user. See [authentication.md](authentication.md).
  LOGINOUT still applies `CAPTIVE` and `RESTRICTED`: the login command procedure runs, and a captive account gets no DCL prompt. A
  remote command is typed into the session like keyboard input, so it gives such an account nothing more.

### Failed logins

Each failed password is reported to VMS break-in detection (`$SCAN_INTRUSION`), so `SHOW INTRUSION` shows it as
`NETWORK address::user` and the `LGI_*` system parameters apply. Once VMS calls the source an intruder, password and key logins for that
user from that address are refused, whatever the server's own counter says. `DELETE/INTRUSION_RECORD "address::user"` lifts it. This
needs `SECURITY` authorized for the service account ([install.md](install.md)); without it nothing is reported.

The server also keeps its own limit (5 failures for a user from an address, 20 from an address, 600 seconds). Password attempts it
turns away are still reported to VMS. If `LGI_BRK_DISUSER` is set, a remote attacker can get accounts disabled, as over TELNET.

Refused public keys are deliberately not reported: clients offer several keys as a matter of course, then fall back to the password,
where failures are reported.

**Gaps you should know about:**

- On a day the account treats as secondary, with different hour limits, LOGINOUT may ask for a user name and time out. The login
  fails; the cause is unknown.

## The server process

Runs as the unprivileged account `TCPIP$SSH`. `IMPERSONATE`, `SYSPRV` and `SECURITY` are authorized but off. The first two are
enabled only around the password check, the key-file read and the session launch; `SECURITY` only around the break-in detection call. It is one image: a flaw in the network-facing code is in the same process
that can raise those privileges.

The installer lets the account read its image and host key but not rewrite them.

## Cryptography

One modern set (see the [README](../../README.md)). DEC C on the VAX has no 64-bit integer type, so the primitives are 32-bit ports
(`vms/crypto/`), not the upstream libraries.

- Known-answer tests check the ported primitives against published vectors or the original implementations.
- **Constant time** has been reviewed only for sntrup761 (no branch on secret data in decapsulation, as compiled by DEC C V6.4 at
  default optimisation). ML-KEM, X25519, Ed25519 and ChaCha20-Poly1305 have **not** been reviewed.

## Randomness

VMS has no random device. The server and client keep a ChaCha20 pool in a file, ratcheted at every use and mixed with system
counters and the clock. The pool is only as good as its first seed, so the installer makes none for `PROD`: you supply it, preferably 44 bytes from `/dev/urandom` on another
machine, moved over an encrypted channel and erased after use ([install.md](install.md)). System counters are
mixed in but given no entropy credit.

## Network exposure

- Keystroke timing is visible on the wire: the server does not implement OpenSSH's keystroke obfuscation extension.
- The only connection limit is the TCP/IP service's `/LIMIT`. The pre-authentication timeout is 300 seconds by the VAX clock.
- A fast or wrong VAX clock shortens or lengthens every timeout.

## Reporting

Report problems to the repository owner, not to the Dropbear project.
