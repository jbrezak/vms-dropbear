$! SSH_CLIENT_INSTALL.COM -- install the SSH client system-wide: SSH.EXE and SSHKEYGEN.EXE in SYS$SYSTEM, the commands SSH and SSHKEYGEN in
$! DCLTABLES (so every user and every new login has them), and their help in SYS$HELP:HELPLIB.HLB (HELP SSH, HELP SSHKEYGEN).
$!
$! RUN BY A SYSTEM MANAGER (SYSPRV and CMKRNL: DCLTABLES is rebuilt as a file and then INSTALLed, which needs CMKRNL).
$! Try   @SSH_CLIENT_INSTALL INSTALL DRYRUN   first: it prints every command and changes nothing.
$!
$!   @SSH_CLIENT_INSTALL  [INSTALL|REMOVE]  [DRYRUN]
$!   (also reachable as  @SSHD_INSTALL CLIENT "" "" "" "" DRYRUN   and   @SSHD_INSTALL CLIENT_REMOVE ...)
$!
$! What it changes, so it can be undone: SYS$COMMON:[SYSLIB]DCLTABLES.EXE is replaced by a new version (the old one is kept as
$! DCLTABLES_BEFORE_SSH.EXE; REMOVE deletes the two verbs from the new one), HELPLIB.HLB gets two modules (REMOVE deletes them; the old library is kept as HELPLIB_BEFORE_SSH.HLB), and two images
$! are copied to SYS$COMMON:[SYSEXE]. Processes started before the install do not see the new commands: log out and in. Until DCLTABLES is
$! installed again after a reboot, nothing else is needed: DCLTABLES.EXE is the file the system loads at boot.
$ SET NOON
$ me = "SSH_CLIENT_INSTALL"
$ verb = F$EDIT(P1,"UPCASE")
$ IF verb .EQS. "" THEN verb = "INSTALL"
$ dry = (F$EDIT(P2,"UPCASE") .EQS. "DRYRUN")
$ IF P1 .EQS. "DRYRUN" THEN dry = 1
$ IF P1 .EQS. "DRYRUN" THEN verb = "INSTALL"
$ IF verb .NES. "INSTALL" .AND. verb .NES. "REMOVE"
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-BADVERB, use INSTALL or REMOVE (and DRYRUN as the second word)"
$   EXIT 2
$ ENDIF
$ srcdir = "VSCODE$ROOT:[DROPBEAR-VMS.SRC]"
$ sshdir = "VSCODE$ROOT:[DROPBEAR-VMS.VMS.SSHD]"
$ vmsdir = "VSCODE$ROOT:[DROPBEAR-VMS.VMS]"
$ sysexe = "SYS$COMMON:[SYSEXE]"
$ dcltab = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ dclbak = "SYS$COMMON:[SYSLIB]DCLTABLES_BEFORE_SSH.EXE"
$ helplib = "SYS$COMMON:[SYSHLP]HELPLIB.HLB"
$ dryword = ""
$ IF dry THEN dryword = " (dry run: nothing is changed)"
$ WRITE SYS$OUTPUT "''me': ''verb'''dryword'"
$ IF .NOT. dry
$ THEN
$   IF .NOT. F$PRIVILEGE("SYSPRV") .OR. .NOT. F$PRIVILEGE("CMKRNL")
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run this as a system manager with SYSPRV and CMKRNL (or use DRYRUN to see the commands)"
$     EXIT 2
$   ENDIF
$ ENDIF
$ IF verb .EQS. "REMOVE" THEN GOTO remove
$!
$! ---- install ---------------------------------------------------------------
$ files = "''srcdir'SSH.EXE,''sshdir'SSHKEYGEN.EXE,''vmsdir'SSH.CLD,''vmsdir'SSHKEYGEN.CLD,''vmsdir'SSH.HLP,''vmsdir'SSHKEYGEN.HLP"
$ i = 0
$chk: f = F$ELEMENT(i,",",files)
$ IF f .EQS. "," THEN GOTO chk_done
$ IF F$SEARCH(f) .EQS.  ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOFILE, ''f' does not exist"
$   EXIT 2
$ ENDIF
$ i = i + 1
$ GOTO chk
$chk_done:
$ CALL run "COPY/LOG ''srcdir'SSH.EXE ''sysexe'SSH.EXE"
$ CALL run "COPY/LOG ''sshdir'SSHKEYGEN.EXE ''sysexe'SSHKEYGEN.EXE"
$ CALL run "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''sysexe'SSH.EXE"
$ CALL run "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''sysexe'SSHKEYGEN.EXE"
$!
$! The commands: a new DCLTABLES.EXE with both verbs added (the CLDs name SYS$SYSTEM:SSH.EXE and SYS$SYSTEM:SSHKEYGEN.EXE).
$ CALL run "COPY ''dcltab' ''dclbak'"
$ CALL run "SET COMMAND ''vmsdir'SSH.CLD /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL run "SET COMMAND ''vmsdir'SSHKEYGEN.CLD /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL run "INSTALL REPLACE ''dcltab'"
$!
$! The help.
$ CALL run "COPY ''helplib' SYS$COMMON:[SYSHLP]HELPLIB_BEFORE_SSH.HLB"
$ CALL run "LIBRARY/REPLACE/HELP ''helplib' ''vmsdir'SSH.HLP"
$ CALL run "LIBRARY/REPLACE/HELP ''helplib' ''vmsdir'SSHKEYGEN.HLP"
$ WRITE SYS$OUTPUT "''me': done. New logins have the commands SSH and SSHKEYGEN and HELP SSH, HELP SSHKEYGEN (log out and in, or SET COMMAND the CLD in this process)."
$ WRITE SYS$OUTPUT "  to undo: @''vmsdir'SSH_CLIENT_INSTALL REMOVE   (the old tables are kept as ''dclbak')"
$ EXIT 1
$!
$remove:
$ CALL run "SET COMMAND /DELETE=SSH /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL run "SET COMMAND /DELETE=SSHKEYGEN /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL run "INSTALL REPLACE ''dcltab'"
$ CALL run "LIBRARY/DELETE=SSH/HELP ''helplib'"
$ CALL run "LIBRARY/DELETE=SSHKEYGEN/HELP ''helplib'"
$ CALL run "DELETE/LOG ''sysexe'SSH.EXE;*,''sysexe'SSHKEYGEN.EXE;*"
$ WRITE SYS$OUTPUT "''me': removed (the saved ''dclbak' is left in place)."
$ EXIT 1
$!
$! Print the command, or run it and stop on a failure.
$run: SUBROUTINE
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "would run: ''P1'"
$   EXIT 1
$ ENDIF
$ WRITE SYS$OUTPUT "$ ''P1'"
$ 'P1'
$ st = $STATUS
$ IF .NOT. st
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-FAILED, the command above failed (status ''st'); stopping. DCLTABLES, if changed, is saved as ''dclbak'."
$   EXIT 2
$ ENDIF
$ EXIT 1
$ ENDSUBROUTINE
