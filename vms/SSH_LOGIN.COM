$! Define the SSH client commands and check this user's SSH setup.
$! Interim build locations; invoke from LOGIN.COM.
$ ssh_image = "VSCODE$ROOT:[DROPBEAR-VMS.SRC]SSH.EXE"
$ keygen_image = "VSCODE$ROOT:[DROPBEAR-VMS.VMS.SSHD]SSHKEYGEN.EXE"
$ IF F$SEARCH(ssh_image) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH_LOGIN: SSH.EXE not found: ''ssh_image'"
$   EXIT 2
$ ENDIF
$ IF F$SEARCH(keygen_image) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH_LOGIN: SSHKEYGEN.EXE not found: ''keygen_image'"
$   EXIT 2
$ ENDIF
$! The commands SSH and SSHKEYGEN. System-wide they are in DCLTABLES (SSH_CLIENT_INSTALL.COM); without that, define them for this process from the
$! CLD files, with the CLD's image name replaced by the build locations above.
$ IF F$SEARCH("SYS$SYSTEM:SSH.EXE") .NES. "" .AND. F$SEARCH("SYS$SYSTEM:SSHKEYGEN.EXE") .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH_LOGIN: the commands SSH and SSHKEYGEN are installed system-wide"
$ ELSE
$   CALL devcommand SSH 'ssh_image'
$   CALL devcommand SSHKEYGEN 'keygen_image'
$   LIBRARY/CREATE/HELP SYS$SCRATCH:SSH_DEV_HELP.HLB
$   LIBRARY/INSERT/HELP SYS$SCRATCH:SSH_DEV_HELP.HLB VSCODE$ROOT:[DROPBEAR-VMS.VMS]SSH.HLP,VSCODE$ROOT:[DROPBEAR-VMS.VMS]SSHKEYGEN.HLP
$   IF F$TRNLNM("HLP$LIBRARY_1") .EQS. "" THEN DEFINE/JOB HLP$LIBRARY_1 SYS$SCRATCH:SSH_DEV_HELP.HLB
$ ENDIF
$
$! The per-user directory SYS$LOGIN:[.SSH] holds KNOWN_HOSTS, CONFIG, ID_ED25519(.PUB), RANDOM.DAT and (read by sshd) AUTHORIZED_KEYS.
$! "SYS$LOGIN:[.SSH]" is not valid DCL when SYS$LOGIN names a directory, so the name is built from the translation: DUA0:[JOHN] -> DUA0:[JOHN.SSH].
$ login = F$TRNLNM("SYS$LOGIN")
$ sshdir = F$EXTRACT(0, F$LENGTH(login) - 1, login) + ".SSH]"
$! CREATE/DIRECTORY on a directory that exists only reports so; keep that quiet.
$ DEFINE/USER SYS$OUTPUT NL:
$ DEFINE/USER SYS$ERROR NL:
$ CREATE/DIRECTORY/PROTECTION=(S:RWE,O:RWE,G,W) 'sshdir'
$ DEFINE/JOB SSH_DIR 'sshdir'          ! SSH_DIR:ID_ED25519 etc. in commands
$ pool = F$TRNLNM("SSH_RANDOM")
$ IF pool .EQS. "" THEN pool = sshdir + "RANDOM.DAT"
$ IF F$SEARCH(pool) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH_LOGIN: no client entropy pool found at ''pool'"
$   WRITE SYS$OUTPUT "Create the per-user pool with:"
$   WRITE SYS$OUTPUT "  SSHKEYGEN -n ''pool'"
$   WRITE SYS$OUTPUT "The pool is ratcheted in place and must remain writable."
$ ELSE
$   WRITE SYS$OUTPUT "SSH_LOGIN: client entropy pool found at ''pool'"
$ ENDIF
$
$ private_key = sshdir + "ID_ED25519"
$ public_key = sshdir + "ID_ED25519.PUB"
$ IF F$SEARCH(private_key) .EQS. "" .OR. F$SEARCH(public_key) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH_LOGIN: no complete Ed25519 identity pair found."
$   WRITE SYS$OUTPUT "Generate one with:"
$   WRITE SYS$OUTPUT "  SSHKEYGEN -t ed25519 -f ''private_key'"
$   WRITE SYS$OUTPUT "Or copy a compatible VMS seed file and its .PUB file to:"
$   WRITE SYS$OUTPUT "  ''private_key' and ''public_key'"
$   WRITE SYS$OUTPUT "Protect the private seed so only its owner can read or write it."
$ ELSE
$   WRITE SYS$OUTPUT "SSH_LOGIN: Ed25519 identity pair found in ''sshdir'"
$ ENDIF
$ EXIT 1
$!
$! devcommand name image: SET COMMAND from a copy of name.CLD whose IMAGE line names this build.
$devcommand: SUBROUTINE
$ OPEN/READ/ERROR=dc_end dc_in VSCODE$ROOT:[DROPBEAR-VMS.VMS]'P1'.CLD
$ OPEN/WRITE dc_out SYS$SCRATCH:SSH_DEV_'P1'.CLD
$dc_loop: READ/END_OF_FILE=dc_done dc_in dc_line
$ IF F$LOCATE("IMAGE ",F$EDIT(dc_line,"TRIM")) .EQ. 0 THEN dc_line = "    IMAGE """ + P2 + """"
$ WRITE dc_out dc_line
$ GOTO dc_loop
$dc_done: CLOSE dc_in
$ CLOSE dc_out
$ SET COMMAND SYS$SCRATCH:SSH_DEV_'P1'.CLD
$dc_end: EXIT 1
$ ENDSUBROUTINE
