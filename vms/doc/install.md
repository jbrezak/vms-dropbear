# Installing and running

Build the images first ([developing.md](developing.md)). The command procedures expect the tree in `VSCODE$ROOT:[DROPBEAR-VMS]`
(define `VSCODE$ROOT` as a concealed logical name for the directory above it).

## Server: `SSHD_INSTALL.COM`

Needs a system manager with `SYSPRV` and `OPER`. TCP/IP Services must be running.

```
@SSHD_INSTALL [port|REMOVE] [password] [uic] [seedfile] [poolfile] [DRYRUN|YES] [PROD|TEST]
```

There are two installations that share only the account and the image:

| | `PROD` (default) | `TEST` |
| --- | --- | --- |
| Service | `SSHD` | `SSH_TEST` |
| Port | 22 | 2224 |
| Home | `SYS$SYSDEVICE:[TCPIP$SSHD]` | `SYS$SYSDEVICE:[TCPIP$SSHD_TEST]` |
| Host key and entropy | yours, required | the public lab files are accepted |

Use `TEST` to try a new build while `PROD` keeps running.

### What the installer does

- Creates the service account `TCPIP$SSH` (default UIC `[3655,6]`) if it does not exist: no interactive, batch or remote login.
  `IMPERSONATE`, `SYSPRV` and `SECURITY` are authorized but are not default privileges; the server enables the first two only to check
  a password, read a user's `AUTHORIZED_KEYS` and start the session, and `SECURITY` only to report to VMS break-in detection.
  Running the installer again on an existing installation adds `SECURITY` ([security.md](security.md), Failed logins).
- Creates the directories, with the service account allowed to read its image, procedure and host key but not to rewrite them.
- Installs the host key and entropy pool you supply (`PROD` makes neither, see below) and shows the key's fingerprint. **Record it** and give
  it to users by some route other than SSH.
- Sets up X11 forwarding (`SSH_X11_SETUP INSTALL`), which adds a marked block to `SYS$MANAGER:SYLOGIN.COM` (the old file is saved).
- Installs the `scp` helper, which every user can run: `SYS$SYSTEM:SSH_SCP.EXE` for `PROD`, `SSH_SCP_TEST.EXE` for `TEST`, so that trying a
  new one does not change port 22. `REMOVE` leaves it.
- Defines and enables the TCP/IP service; for port 22 also enables it across reboots.

### Steps

1. Look first. This prints every command and changes nothing:

   ```
   $ SET DEFAULT VSCODE$ROOT:[DROPBEAR-VMS.VMS]
   $ @SSHD_INSTALL "" "" "" "" "" DRYRUN PROD
   ```

2. Install the test service. The password is needed only if the account must be created, and is not stored.
   The lab key is in the repository, so anyone can impersonate this server: test with a throwaway VMS account.

   ```
   $ SET PROCESS/PRIVILEGES=(SYSPRV,OPER)
   $ @SSHD_INSTALL "" "<service-account-password>" "[3655,6]" "" "" YES TEST
   ```

   From another computer, `ssh -p 2224 user@vax` should reach a `$` prompt; a wrong password should be refused.

3. Install production:

   ```
   $ @SSHD_INSTALL "" "" "[3655,6]" "" "" YES PROD
   $ TCPIP SHOW SERVICE SSHD /FULL
   ```

4. **Add to `SYS$MANAGER:SYSTARTUP_VMS.COM`.** The two logical name tables used by X11 forwarding and the login lockout do not
   survive a reboot:

   ```
   $ @SYS$SYSDEVICE:[TCPIP$SSHD]SSH_X11_SETUP TABLE
   ```

### The host key and entropy

VMS has no random device, and the installer does **not** make the host key or the entropy pool for `PROD`: you supply both (P4 and P5).
A second run of the installer on an installed system may leave them empty and keeps what is installed. `TEST` accepts the public lab files in
the repository; port 22 refuses them. Two files are needed:

| File | Content | Used for |
| --- | --- | --- |
| host seed (P4) | 32 random bytes as 64 hex digits | the server's Ed25519 host key; its fingerprint is what users verify |
| entropy pool (P5) | 44 random bytes as 88 hex digits | the starting state of the server's random number generator |

Each is a one-time **bootstrap** input: the installer copies it into the service's own directory, the pool is then ratcheted and rewritten at
every connection, and every copy you made for the transfer must be erased afterwards. The pool is only as good as its first seed.

**Option A: an external entropy source (preferred).** On a machine with `/dev/urandom` that you trust, not on the VAX:

```
$ umask 077
$ head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' > HOST_SEED.HEX; echo >> HOST_SEED.HEX
$ head -c 44 /dev/urandom | od -An -vtx1 | tr -d ' \n' > POOL.HEX;      echo >> POOL.HEX
```

Move both files to the VAX over a channel that is encrypted or physically controlled: not telnet, not FTP, not an unencrypted share. On a
first install that can be a simulator disk image, removable media or a console transfer. Do not use the `TEST` service for it: its host key is public,
so anyone on the network can impersonate it. Then:

```
$ @SSHD_INSTALL "" "" "[3655,6]" SYS$LOGIN:HOST_SEED.HEX SYS$LOGIN:POOL.HEX YES PROD
$ DELETE/ERASE SYS$LOGIN:POOL.HEX;*,SYS$LOGIN:HOST_SEED.HEX;*
$ MCR SYS$SYSDEVICE:[TCPIP$SSHD]SSHKEYGEN -l -f SYS$SYSDEVICE:[TCPIP$SSHD]HOST_SEED.HEX   ! the fingerprint: RECORD IT
```

Erase the originals on the source machine too (`shred -u`, or `rm -P` on macOS; neither is reliable on SSDs or copy-on-write file systems,
so keep the files on a RAM disk or an encrypted volume if that matters to you).

**Option B: typed entropy, made on the VAX.** `SSHKEYGEN /MAKE_ENTROPY=file /TYPED` mixes the timing of your keystrokes into a pool. It is
better than the default (system counters, the clock and timing jitter: **weak** on an emulated machine, as unpredictable as the host's
scheduling), and worse than Option A:

```
$ SSHKEYGEN :== $VSCODE$ROOT:[DROPBEAR-VMS.VMS.SSHD]SSHKEYGEN.EXE
$ SSHKEYGEN /MAKE_ENTROPY=SYS$LOGIN:KEY_ENT.HEX /TYPED         ! type irregularly; repeat for POOL.HEX
$ SSHKEYGEN /MAKE_ENTROPY=SYS$LOGIN:POOL.HEX /TYPED
$ SSHKEYGEN SYS$LOGIN:HOST_SEED.HEX /ENTROPY_FILE=SYS$LOGIN:KEY_ENT.HEX /COMMENT="vax host key"
$ @SSHD_INSTALL "" "" "[3655,6]" SYS$LOGIN:HOST_SEED.HEX SYS$LOGIN:POOL.HEX YES PROD
$ DELETE/ERASE SYS$LOGIN:KEY_ENT.HEX;*,SYS$LOGIN:POOL.HEX;*,SYS$LOGIN:HOST_SEED.HEX;*
```

Typed-key timing is visible to anyone watching a network session (telnet shows every keystroke). Type on a network you trust, over SSH
rather than telnet.

**The client's pool** (`[.SSH]RANDOM.DAT`, one per user) is the same 88 hex digits and is bootstrapped the same way: either
`SSHKEYGEN /MAKE_ENTROPY=[.SSH]RANDOM.DAT /TYPED`, or 44 bytes from `/dev/urandom` moved over an encrypted channel, then the transferred copy erased.

## Operating the server

| Task | How |
| --- | --- |
| Update the image | copy the new build to `[TCPIP$SSHD_TEST]SSHD.EXE`, test on 2224, then copy the same file to `[TCPIP$SSHD]SSHD.EXE`. Each connection starts a new process, so nothing needs restarting. A changed `scp` helper goes to `SYS$SYSTEM:SSH_SCP_TEST.EXE` first, then to `SSH_SCP.EXE` |
| Roll back | copy the previous version of `SSHD.EXE` over the current one |
| Rerun the installer | keeps the installed host key and pool |
| Remove the service | `@SSHD_INSTALL REMOVE` (add `"" "" "" "" "" TEST` for the test service) |
| Logs | `SYS$SYSDEVICE:[TCPIP$SSHD.LOG]SSHD_<pid>.LOG` and `.ERR`, one pair per connection. They grow without limit: delete old ones |
| Connection limit | the service's `/LIMIT` (the installer sets 8) |
| Failed logins | `SHOW LOGICAL/TABLE=SSH$FAIL *`; clear with `DEASSIGN/TABLE=SSH$FAIL/USER_MODE name` |
| Back up | `[TCPIP$SSHD]`, keeping the host seed and pool where others cannot read them |

### Settings

Logical names read by the server. Define them system-wide, or as process logicals in the installed `SSHD_RUN.COM` (the installer
replaces that file).

| Name | Meaning | Default |
| --- | --- | --- |
| `SYS$ANNOUNCE`, `SSHD_BANNER` | text shown before login | none |
| `SSHD_FAIL_MAX` | failures for one user from one address before lockout | 5 |
| `SSHD_FAIL_SRC_MAX` | failures from one address | 20 |
| `SSHD_FAIL_WINDOW` | lockout window, seconds | 600 |
| `SSHD_X11_MAX` | X11 connections open at once per session | 16 |
| `SSHD_TERM_8BIT` | set to 1 to give the terminal `EIGHTBIT` | off |
| `SSHD_REKEY_BURST`, `SSHD_REKEY_WINDOW` | client-started rekeys allowed per window, and its seconds | 4, 60 |

## Client: `SSH_CLIENT_INSTALL.COM`

Installs `SSH` and `SSHKEYGEN` for everyone: images in `SYS$COMMON:[SYSEXE]`, the commands in `DCLTABLES`, help in `HELPLIB`.
Needs `SYSPRV` and `CMKRNL`. The old `DCLTABLES` and help library are kept as `*_BEFORE_SSH`.

```
$ @SSH_CLIENT_INSTALL INSTALL DRYRUN
$ @SSH_CLIENT_INSTALL
$ @SSH_CLIENT_INSTALL REMOVE
```

Users must log out and in to see the new commands. To try the client without installing it, run `@SSH_LOGIN` from the build tree.

## The PCSI kit: `BUILD_KIT.COM`

The project's releases come as a PCSI kit, `DROPBEAR-VAXVMS-SSH-V2695-<n>-1.PCSI`: `PRODUCT INSTALL SSH /SOURCE=<directory>` installs the server on
port 22, the `SSH` and `SSHKEYGEN` commands and the scp helper. You can make the same kit from your own build.

1. Build everything with MMS ([developing.md](developing.md)), so the four images exist: `[.SRC]DROPBEAR_SSHD.EXE`, `[.SRC]SSH.EXE`,
   `[.VMS.SSHD]SSHKEYGEN.EXE` and `[.VMS]SSH_SCP.EXE`.
2. From the build root run `@[.VMS]BUILD_KIT.COM`. It gathers the images, the procedures, CLD and help files and the kit inputs in `vms/kit/`
   into `[.KIT.MAT]`, then runs `PRODUCT PACKAGE SSH` on `vms/kit/DROPBEAR_PDF.TXT`. PCSI asks "Do you want to continue?": press Return. The kit
   is written to `[.KIT]`, in the sequential format.
3. The version is the one in the first line of `vms/kit/DROPBEAR_PDF.TXT`. PCSI version fields are two digits (`V26.95` is Dropbear 2026.95), and
   `-<n>` is the port's own number. Change the number there before you make a kit that differs from a published one, because PCSI orders
   `-0A` below `-1`, `-2` and `-10`.

The kit holds the same files as `SSHD_INSTALL.COM` installs, plus `DROPBEAR$INSTALL.COM` and `DROPBEAR$REMOVE.COM`, which run inside PCSI. If
there is no host key or entropy pool, the kit makes weak ones and prints `%DROPBEAR-W-WEAKENT`: install your own first (see above).
