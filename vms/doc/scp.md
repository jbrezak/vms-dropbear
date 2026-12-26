# Design: `ssh-copy-id` and `scp`

Status: `ssh-copy-id` is implemented in both directions (`vms_chansession.c`, `vms_auth_install_keys` in `vms_auth.c`,
`SSH/COPY_ID` in the client). The server side of `scp` handles files, directory trees and wildcards in both directions; the VMS `scp` client is
not done.
`sftp` is out of scope.

## 1. `ssh-copy-id` (first: it is a primary use and needs neither `scp` nor a helper process)

### VMS as the receiver

OpenSSH's `ssh-copy-id` (10.6) does this:

1. Reads the server's version string.
2. For each key, `ssh ... host exit` with public key only. Success means the key is already there; `Permission denied` means it is
   missing. DCL's `EXIT` gives exit status 0.
3. `ssh host "exec sh -c 'cd; umask 077; AUTH_KEY_FILE=\".ssh/authorized_keys\"; ... cat >> ...'"` with the new keys on standard
   input.

Step 3 cannot run as written on VMS: there is no `sh`, the command is longer than the server's 300-character limit, and a remote command has no
usable standard input. The server therefore recognises the command (an `exec sh -c` that sets
`umask 077`, targets `.ssh/authorized_keys` and appends to it) before the length check and does the work itself, without DCL or a terminal:

- read standard input to end of file, with a size limit;
- accept only lines that are valid public keys, without options;
- append them to `SYS$LOGIN:[.SSH]AUTHORIZED_KEYS` as the user (persona assumed, `SYSPRV` off), creating `[.SSH]` and the file with
  owner-only access if missing;
- return exit status 0, or a message on standard error and 1.

Only the default target file is accepted (`ssh-copy-id -t` is refused). `ssh-copy-id -s` (SFTP) is not supported. `CAPTIVE` and
`RESTRICTED` accounts are refused.

### VMS as the sender

`SSH/COPY_ID[=file] "user@host"` (default `SSH_DIR:ID_ED25519.PUB`). The client sends a shell command of the same kind as OpenSSH's, with
the public key on standard input, so Unix servers run it and this server recognises it. A key already in the file is not added again. A
file that is not a public key is refused. The command is fixed, so it is built into the client rather than quoted in a DCL procedure; the
client's only new input path is this small file, held in memory (`vms_cli_input_keys` in `vms_cli_term.c`). `scp` will need binary
standard input in general.

## 2. Storing files (`scp`)

Received files are stored byte for byte. A wrong text/binary guess then changes only the record format, never the content.

| Receiving | RMS format |
| --- | --- |
| Looks like text (see `vms_textclass.c`: no NUL or control bytes; valid UTF-8 if any byte is 128 or more) | `STREAM_LF` |
| Anything else | FIXED 512 with a byte-exact end of file |

| Sending | Bytes sent |
| --- | --- |
| VAR or VFC with carriage control | Converted to LF text |
| Everything else, including VAR without carriage control | As stored, up to end of file |

This differs from DEC's `rcp` (TCP/IP V5.1, measured on the test system), which stores everything received as `STREAM_LF` and converts VAR files
without carriage control, such as `.OBJ`, into lines. `scp` carries no RMS attributes; preserving them between two VMS hosts can be an
option later.

The size is sent before the data, so a record file needs one pass to count it. With FORTRAN carriage control the first byte of each record
is dropped, `0` adding a blank line and `1` a form feed. Only sequential files are sent. A file being written by someone else cannot be
opened, and a file whose transfer is cut short is deleted.

### Names

A
name is one component of a path; a legal ODS-2 name is `NAME.TYPE`, each part up to 39 of `A-Z 0-9 $ - _`, matched without case.

| Name on the other system | Stored as | Sent back as |
| --- | --- | --- |
| `readme.txt` | `README.TXT` | `readme.txt` |
| `Makefile` | `MAKEFILE.` | `makefile` |
| `.profile` | `$PROFILE.` | `.profile` |
| `.foo.txt` | `$FOO.TXT` | `.foo.txt` |
| `.plain.txt.Qld2y3Ehai` | `$PLAIN$TXT.QLD2Y3EHAI` | `.plain$txt.qld2y3ehai` |
| `.git` (directory) | `$GIT.DIR` | `.git` |
| `a.tar.gz`, `my file`, a name part over 39 characters | refused | |
| `._name` (macOS AppleDouble), a directory with a dot | refused | |

Rules:

- Stored in upper case, sent in lower case; the original case is lost.
- A leading dot is stored as `$`, and so is every other dot of such a name except the last, which separates the type. Those extra dots are
  not recovered.
- A stored leading `$` is sent as a dot, so `.foo` and `$foo` are one file, and a VMS file that really begins with `$` is sent as a dot file.
- Nothing else is altered or cut: a name that cannot be stored is refused.

The functions are `vms_rf_name` and `vms_rf_name_out` in `vms_rmsfile.c`.

The text rule looks only at the first 4096 bytes. `vms_rmsfile_test.c` tests the layer on the VAX.

## 3. `scp` on each side

### Server

`scp -t` and `scp -f` cannot go through the pseudo-terminal. The server logs the user in as for any remote command (`LOGINOUT`,
`LOGIN.COM`, account restrictions and quotas as usual; a captive account never reaches the helper) and the command it types runs a helper:

```
$ MCR SYS$SYSTEM:SSH_SCP.EXE input-mailbox output-mailbox "-t" "path"
```

The SSH channel is connected to the two mailboxes (`vms_scpsrv.c`), not to the terminal. What DCL prints is kept only to report a
transfer that fails before the helper says anything. The logical name `SSHD_SCP_IMAGE` replaces the image, for tests.

The mailboxes are made under the user's persona: the user owns them, group and world have no access. VMS checks mailbox protection on
every I/O, not only when the channel is assigned, so the server raises `SYSPRV` while it queues one.

The helper (`vms_scp_helper.c`) speaks the protocol itself and uses the file layer of section 2. It handles files, several at once into
a directory, a new target name, trees (`-r`) and wildcards. `-p` is accepted and ignored.

| Path | Means |
| --- | --- |
| empty, `.`, `~` | the login directory |
| `docs/a.txt`, `~/docs/a.txt` | from the login directory; each part follows the name rules |
| `DUA1:[DIR]A.TXT`, `SYS$LOGIN:A.TXT`, `[.SUB]` | a VMS file specification, with RMS's own rules for defaults |
| `*.c`, `docs/a?.txt` | wildcards in the last part, as a shell matches them but without regard to case |
| `DUA1:[DIR]*.C` | wildcards in a VMS specification are RMS's (`*`, `%`); the newest versions unless a version is given |
| `/a/b`, `..` | refused |

- **`-r`** follows Unix: a target that does not exist becomes the top directory, one that exists gets the tree inside it. A directory is
  `NAME.DIR`; names follow the rules above, and one that cannot be stored is skipped with everything under it. New directories get VMS's
  usual protection plus delete access for the owner and the system, which VMS would leave out, so what `scp` made can be deleted without
  `SET SECURITY`. ODS-2 allows eight levels.
- **Wildcards** are matched against the names as they are sent, in lower case, or in upper case if the pattern is all upper case (the
  client checks each name against its pattern, with regard to case). `*` does not match a leading dot.

To fetch a file by a VMS specification, the client needs `-T` as well (`scp -O -T`): it checks that the name sent back matches the one
asked for, and the server sends only the file's name, not its directory.

Measured on V7.3: 2 MB in 5 seconds up and 6 down, login included.

### Client

Keep the protocol code of `src/scp.c`, replace its file access with the RMS layer, and give `SSH` a mode with binary standard input and
output while the password prompt stays on the terminal.

OpenSSH 9 and later need `scp -O`.

## 4. Order

1. `ssh-copy-id` receiver, then sender. Done.
2. RMS file layer. Done.
3. The path from the server to a helper. Done.
4. The helper: single files, `-r` and wildcards. Done. Then the VMS client.

`SSHD_INSTALL.COM` installs the helper as `SYS$SYSTEM:SSH_SCP.EXE`.

Paths may be written either way (`docs/a.txt`, `DUA1:[DIR]A.TXT`; a `[` or `:` means VMS style). A file received that exists becomes a
new version; the newest is sent. `-p` (times and permissions) is left for later.
