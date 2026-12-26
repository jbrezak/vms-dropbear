# How VMS password and public-key login were worked out

The part of VMS that logs a user in (LOGINOUT, SYSUAF handling, the persona services) has no source available to this project. This
page records what was used instead, what was tried, what was measured and what remains unknown. Target: OpenVMS VAX V7.3.
Implementation: `vms/vms_auth.c` and the session launch in `vms/vms_chansession.c`. Worked out on 9 December 2026.

## 1. Sources of knowledge

| Source | What it gave | How far to trust it |
| --- | --- | --- |
| The assistant's background knowledge (Claude) | the candidate mechanisms and names: `$GETUAI`, `$HASH_PASSWORD`, `$PERSONA_CREATE`/`ASSUME`/`DELETE`, `$CREPRC` with `PRC$M_NOPASSWORD`, `$SCAN_INTRUSION` | **origin not traceable**; used only as hypotheses to test |
| The system's own definitions: `SYS$LIBRARY:SYS$STARLET_C.TLB` (modules `PRCDEF`, `UAIDEF`, `PRVDEF`) | flag and item-code values | authoritative for the target |
| `SYS$LIBRARY:STARLET.OLB`, searched for entry-point names | whether a service exists on V7.3 (there is no `$ACM`) | authoritative |
| `AUTHORIZE`, `INSTALL` listings on the target | account privileges; the privileges LOGINOUT is installed with | authoritative |
| Small probe programs run on the target | the behaviour, which is what the design rests on | measured, V7.3 only |
| Web searches | names of the authorized-keys file used by other VMS SSH servers; the `$SCAN_INTRUSION` interface | secondary |

**The DECUS SSH/1 server** ([source archive](https://www.digiater.nl/openvms/decus/vmslt02a/vu/ssh_server_015.zip), Ohio State
University, David Jones) publishes the same general technique: `$HASH_PASSWORD` to check the password, a persona, and `$CREPRC` of
LOGINOUT with `PRC$M_NOPASSWORD` (`cport_sshlogin.c`, `ssh_loginout.c`, `initiator.c`). What the record shows:

- design notes of 14 November mention its separate privileged "initiator" and its list of privileges, so parts of it were read early
  (that session has no transcript);
- no transcript of the login work of 9 December shows its login code being read;
- a line-by-line comparison (12 December) of our code with its sources finds two common lines, neither in the login code.

So the technique is not new and is documented in public source; no code was copied from it. It is listed here so a reader can compare.

No disassembly or dump of LOGINOUT or any other system image appears in the surviving record.

## 2. The questions, in order

### 2.1 Can an unprivileged server check a password? (`auth_probe.c`)

No. `$GETUAI` of another user's record and `$HASH_PASSWORD` need privilege, and V7.3 has no `$ACM`.

### 2.2 Can LOGINOUT do the checking? (`login_relay_probe.c`)

Yes. Open a pseudo-terminal (PTD), start LOGINOUT on it, wait for `Username:` and `Password:`, type the SSH client's answers, and
look for the DCL prompt. LOGINOUT then applies all SYSUAF rules. Measured: `Username:` at 170 ms, `Password:` at 270 ms, prompt at
570 ms; `User authorization failure` at about 300 ms. Found on the way: LOGINOUT's prompt begins with a NUL, so matching must not use
`strstr`; PTD writes go in 8-byte pieces.

This needs no privilege, but it cannot serve public-key login, where there is no password to type. It was not kept.

### 2.3 Can a user be logged in without the password? (`persona_probe.c`, `persona_login_probe.c`)

Run detached as the server's account, holding only `NETMBX`, `TMPMBX`, `IMPERSONATE`, `SYSPRV`:

| Tried | Result |
| --- | --- |
| assume the persona, **then** create the PTD, start LOGINOUT with `PRC$M_NOPASSWORD` | logged in as the user, no prompt |
| create the PTD first, then assume | `Username:` prompt (LOGINOUT compares the terminal's creator with the process) |
| persona, no `PRC$M_NOPASSWORD` | `Username:` prompt |
| `PRC$M_NOPASSWORD` without a persona | logs in as the creating process's own user |
| `PRC$M_INHERIT_PERSONA` | `$CREPRC` fails on V7.3 |
| `IMPERSONATE` alone, or with `SECURITY` or `CMKRNL` | `$PERSONA_CREATE` fails (`0x28E4`) |
| `RUN/DETACH/AUTHORIZE/UIC=` as SYSTEM | the creator's identity is kept |
| batch `SUBMIT/USER=` | not available (no queue manager on the system) |

**Recipe:** `$PERSONA_CREATE(user)`; `$PERSONA_ASSUME` (security, accounting, job-wide); `PTD$CREATE`; `$CREPRC` of
`SYS$SYSTEM:LOGINOUT.EXE` with `PRC$M_DETACH|PRC$M_INTER|PRC$M_NOPASSWORD`; revert the persona.

### 2.4 What does LOGINOUT still check when the password is skipped?

Probed with a throwaway account (since removed):

| Account state | Enforced by the system on this path? |
| --- | --- |
| `DISUSER` | yes: `$PERSONA_CREATE` fails (`0x2C1A`) |
| expired account | yes: no session |
| `/NOINTERACTIVE`, `/NOLOCAL`, `/NOREMOTE`, `/NODIALUP` (access hours) | **no** |

So the server has to apply the policy itself. This is the most important finding on this page: anyone reusing the recipe without
these checks lets users in outside their permitted hours.

## 3. What was built

**Privileges.** The service account is authorized `IMPERSONATE` and `SYSPRV` but does not have them by default. They are enabled only
while checking a password, reading a key file or launching the session, and the persona revert is verified by the process's user name
(`$PERSONA_ASSUME(0)` returns `0xFFA`, which is not a plain success). If the revert fails the process exits.

**User name.** 1 to 12 of letters, digits, `_`, `$`, checked and upper-cased before it reaches a system service.

**Account policy**, applied to both methods: refuse `DISUSER`, expired password, password lifetime, expired account, and the `REMOTE`
class hour masks with `PRIMEDAYS` (a set hour bit means *not* allowed; a set day bit means a secondary day).

**Password.** `$GETUAI` for the hash, salt and algorithm; the password is upper-cased; `$HASH_PASSWORD`; compare. Accounts with a
secondary password are refused. The client sees the same failure for every reason; the reason goes to the log.

**Public key.** Signature verification is upstream Dropbear's (Ed25519 here). The VMS part opens the user's own
`SYS$LOGIN:[.SSH]AUTHORIZED_KEYS` (OpenSSH format) with the persona assumed and `SYSPRV` off, so file protection applies as the user.
Lines with options are refused. (Process Software SSH2 uses this file name; HP TCP/IP Services SSH uses `[.SSH2]AUTHORIZATION`.)

**Failed attempts.** The server keeps its own counts in the `SSH$FAIL` logical name table (5 per user and address, 20 per address,
600 s). Since 12 December it also reports each failed password with `$SCAN_INTRUSION` (`SECURITY`, enabled only for that call), and
asks before accepting a login whether VMS is evading the source. Measured: a `NETWORK` job type with source node and source user gives a
`NETWORK node::user` record; a `REMOTE` job type without a terminal is recorded by user name alone, which would lock the user out from
everywhere. VMS answered `SECSRV$_SUSPECT` for failures one to five and `SECSRV$_INTRUDER` from the sixth (`LGI_BRK_LIM` 5).

## 4. Tested, and not

Tested on one OpenVMS VAX V7.3 system with OpenSSH from macOS: password and key login with no LOGINOUT prompt; a key that is not in the file, the `none`
method and a user name containing `;` are refused; hour masks allow and deny; the failure counter blocks a source.

Not done, or unknown:

- `CAPTIVE` and `RESTRICTED` are applied by LOGINOUT on this path (tested 12 December); `AUTOLOGIN` accounts are refused by the server.
- The SYSUAF login-failure count and last-login times were not checked.
- Secondary passwords are not supported.
- On a secondary day with the primary hours closed, the server allowed a login and LOGINOUT then asked for `Username:` and timed out.
  It fails closed; the cause was not found.
- Login command procedures under this path were not examined by the probes.
- Nothing here has had an independent security review. All results are for VAX V7.3.

## 5. Repeating the work

The probe programs are not part of this repository. To repeat the work, write small programs that call the services named above, run them detached
under the service account's UIC with exactly the privileges above, use a throwaway account for anything that tests refusals, and do not test
wrong passwords against `SYSTEM`.
