# Using SSH on and to the VAX

## Connecting to the VAX

```
ssh user@vax                       an interactive session
ssh user@vax "SHOW SYSTEM"         one DCL command; its status becomes ssh's exit status
ssh -Y user@vax                    with X11 forwarding
```

The user name is the VMS user name (up to 12 letters, digits, `_`, `$`); you get a normal interactive login with `SYLOGIN` and
`LOGIN.COM`, and no second `Username:` prompt.

### Public-key login

From a computer with OpenSSH, `ssh-copy-id -i ~/.ssh/id_ed25519.pub user@vax` installs your key. Or put your OpenSSH public key line (`ssh-ed25519 AAAA...`) in `SYS$LOGIN:[.SSH]AUTHORIZED_KEYS.` on the VAX. Only Ed25519 keys work,
and lines carrying options (`command=`, `from=` and so on) are refused. The file is read with your own access rights.

### Remote commands

The command is run as one DCL line in your own login process, so it sees your `LOGIN.COM`. Success gives exit status 0; a failure
gives the VMS message number or severity. There is no standard input for the command.

### Copying files

```
scp -O notes.txt user@vax:                 # to your login directory
scp -O data.bin user@vax:docs/             # into [.DOCS]
scp -O user@vax:notes.txt .
scp -O -T 'user@vax:DUA1:[DIR]A.TXT' .     # by VMS file specification
```

OpenSSH 9 and later need `-O` (there is no `sftp`). Files arrive byte for byte: what looks like text is stored as `STREAM_LF`, the rest as
fixed 512-byte records. VMS text files are sent as ordinary text lines. A file that already exists gets a new version.

Names that are not legal on VMS are refused, not altered: `a.tar.gz` has two dots, so name the target (`scp -O a.tar.gz user@vax:a.tgz`).
`.profile` is stored as `$PROFILE.`. `scp -O -r` copies a directory tree, and wildcards work in either direction (quote a remote one:
`'user@vax:*.c'`). [scp.md](scp.md) has the full rules.

### Terminals

The `TERM` your client sends picks the VMS terminal type: `xterm` and its relatives (and most modern emulators) become VT200;
`vt100` to `vt520` map to the matching DEC type; `screen`, `tmux`, `linux` and anything unrecognised become VT102; `dumb` is left
unknown. A `LOGIN.COM` that runs `SET TERMINAL/INQUIRE` can override this.

Resizing your window updates the VMS terminal size. VMS has no resize signal, so a full-screen program may not notice until it next
redraws or is restarted.

### X11

Programs such as `RUN SYS$SYSTEM:DECW$CLOCK` open on your screen; `DECW$DISPLAY` is set for you. You need an X server on your
computer (XQuartz on a Mac). **Use `-Y`** (or `ForwardX11Trusted yes`) for DECterm: with `-X`, XQuartz refuses some of its requests.

## Connecting from the VAX

The VMS client has limits: it does not follow window resizes, it reads only some X11 displays, it has no `scp`, and `SSH/COPY_ID` needs a
Unix shell on the far host. See "Known limits of the VMS client" in [RELEASE_NOTES.md](../RELEASE_NOTES.md).

`HELP SSH` and `HELP SSHKEYGEN` describe every qualifier.

```
$ SSH "user@host.example"
$ SSH HOST /USER=john /PORT=2222
$ SSH "user@host.example" "uname -a"
$ SSH /X11 otherhost
```

**Quote `user@host`**: unquoted, DCL reads `@host` as a command procedure.

### Keys

```
$ SET DEFAULT SYS$LOGIN
$ CREATE/DIRECTORY [.SSH]                  ! if you have none
$ SSHKEYGEN /MAKE_ENTROPY=[.SSH]RANDOM.DAT    ! once
$ SSHKEYGEN [.SSH]ID_ED25519                  ! makes the key pair
```

The client also reads an unencrypted OpenSSH private key made by `ssh-keygen -t ed25519`. Passphrase-protected keys are refused.

To log in somewhere with your key, install its public half there once, on a host with a Unix shell (you are asked for the password that time; not for a VMS host, see [RELEASE_NOTES.md](../RELEASE_NOTES.md)):you are asked for the password that time):

```
$ SSH/COPY_ID "user@host"
```

`host` may be a name or a numeric address.

### Your files, in `[.SSH]` under your login directory

| File | Purpose |
| --- | --- |
| `KNOWN_HOSTS.` | hosts you have accepted, OpenSSH format |
| `CONFIG.` | `Host`, `HostName`, `Port`, `User`, `IdentityFile` |
| `ID_ED25519.`, `ID_ED25519.PUB` | your key |
| `RANDOM.DAT` | the client's entropy pool; must be writable |
| `AUTHORIZED_KEYS.` | keys allowed to log in as you (read by the server) |

`KNOWN_HOSTS` records the host name without the port, so two servers on one host with different keys conflict.

These files have no file type: the names end in a dot (`KNOWN_HOSTS.`, `AUTHORIZED_KEYS.`). A file made by hand with DCL `OPEN/WRITE` or `CREATE` gets `.DAT` or another
default type and is not read, so rename it (`RENAME [.SSH]KNOWN_HOSTS.DAT [.SSH]KNOWN_HOSTS.`).

### X11 from the VAX

`SSH /X11 host` shows that host's X programs on the display this process uses. The usual case is a chain: `ssh -Y` from your computer
to the VAX, then `SSH /X11` onward.
