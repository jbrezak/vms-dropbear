$! SSHD_INSTALL.COM -- install the Dropbear-engine sshd as a TCP/IP Services service, create its account, or
$! remove the service. Background and procedure: vms/doc/install.md.
$!
$! RUN BY A SYSTEM MANAGER (AUTHORIZE and TCPIP SET SERVICE need system privileges). BUILDER cannot.
$! Try   @SSHD_INSTALL 2225 "" "" "" "" DRYRUN   first: it prints every command it would run and changes nothing.
$!
$!   @SSHD_INSTALL  [port|REMOVE]  [password]  [uic]  [seedfile]  [poolfile]  [DRYRUN|YES]  [PROD|TEST]
$!      port       TCP port of the service (default 22 for PROD, 2224 for TEST). The service
$!                 definition is deleted and made again every run (SET SERVICE replaces the whole record, and a
$!                 changed port needs that), so moving the port is "@SSHD_INSTALL 22". REMOVE: disable and delete
$!                 the service (account, directories and files stay).
$!      password   password of the service account, needed only to CREATE it (never stored here); a site-generated
$!                 one. It is never used to log in: the account has no interactive, batch or remote access.
$!      uic        UIC of the service account (default [3655,6]). It must be the account's own if it exists.
$!      seedfile   32-byte Ed25519 host seed, 64 hex digits. poolfile   entropy pool, 88 hex digits.
$!                 PROD needs BOTH, made from good entropy (an external source, or typed: vms/doc/install.md), unless
$!                 HOST_SEED.HEX and ENTROPY_POOL.HEX are already installed: then both may be left empty and are kept as
$!                 they are. PROD never makes them itself. It prints the host key fingerprint: RECORD IT.
$!                 TEST with both empty: the LAB VSCODE$ROOT:[DROPBEAR-VMS.VMS.SSHD]TEST_HOST_SEED.HEX and TEST_ENTROPY.HEX, which
$!                 are in the repository: PUBLIC. Port 22 refuses the lab seed and pool, whether given or left from an earlier run.
$!      DRYRUN     print the commands, change nothing.   YES   do not stop to ask about the UIC group.
$!      PROD|TEST  which installation (default PROD). Both use the same service account and the same image, but
$!                 nothing else is shared:
$!                    PROD  service SSHD      port 22    home SYS$SYSDEVICE:[TCPIP$SSHD]       (real host key and pool)
$!                    TEST  service SSH_TEST  port 2224  home SYS$SYSDEVICE:[TCPIP$SSHD_TEST]  (the lab key is fine)
$!                 so a new build can be tried on the TEST service while PROD keeps running the previous image.
$!                 The option goes in P7 (REMOVE too:  @SSHD_INSTALL REMOVE "" "" "" "" "" TEST).
$!
$! Layout (SYS$SYSDEVICE:[TCPIP$SSHD]): the home directory belongs to whoever installs, the service account only READS
$! it (ACL), so a compromised connection process cannot replace its own image or procedure. [.VAR] (the entropy pool,
$! rewritten on every connection) and [.LOG] belong to the service account. The legacy [TCPIP$SSH] is not touched.
$! A configuration file that already exists is KEPT, never replaced (so a real host key survives a rerun).
$!
$ SET NOON
$ ON CONTROL_Y THEN GOTO abort
$ inst = F$EDIT(P7,"UPCASE")
$ IF inst .EQS. "" THEN inst = "PROD"
$ IF inst .NES. "PROD" .AND. inst .NES. "TEST"
$ THEN
$   WRITE SYS$OUTPUT "%SSHD_INSTALL-F-INSTANCE, P7 must be PROD or TEST"
$   EXIT 2
$ ENDIF
$ port = "22"
$ IF inst .EQS. "TEST" THEN port = "2224"
$ IF P1 .NES. "" .AND. F$EDIT(P1,"UPCASE") .NES. "REMOVE" THEN port = P1
$ pw = P2
$ uic = "[3655,6]"
$ IF P3 .NES. "" THEN uic = P3
$ srcdir   = "VSCODE$ROOT:[DROPBEAR-VMS.SRC]"
$ vmsdir   = "VSCODE$ROOT:[DROPBEAR-VMS.VMS]"
$ sshdir   = "VSCODE$ROOT:[DROPBEAR-VMS.VMS.SSHD]"
$ labseed  = sshdir + "TEST_HOST_SEED.HEX"
$ labpool  = sshdir + "TEST_ENTROPY.HEX"
$ seedfile = labseed
$ IF P4 .NES. "" THEN seedfile = P4
$ poolfile = labpool
$ IF P5 .NES. "" THEN poolfile = P5
$! PROD with no seed and no pool given: both must be installed already (genkeys only keeps them and shows the fingerprint)
$ gen = 0
$ IF inst .EQS. "PROD" .AND. P4 .EQS. "" .AND. P5 .EQS. "" THEN gen = 1
$ opt = F$EDIT(P6,"UPCASE")
$ dry = (opt .EQS. "DRYRUN")
$ dirname  = "TCPIP$SSHD"
$ service  = "SSHD"
$ procname = "TCPIP$SSHD"
$ IF inst .EQS. "TEST"
$ THEN
$   dirname  = "TCPIP$SSHD_TEST"
$   service  = "SSH_TEST"
$   procname = "TCPIP$SSHD_TEST"
$ ENDIF
$ home     = "SYS$SYSDEVICE:[''dirname']"
$ vardir   = "SYS$SYSDEVICE:[''dirname'.VAR]"
$ IF gen .AND. F$EDIT(P1,"UPCASE") .NES. "REMOVE" .AND. F$EXTRACT(0,6,F$EDIT(P1,"UPCASE")) .NES. "CLIENT"
$ THEN
$   IF F$SEARCH("''home'HOST_SEED.HEX") .EQS. "" .OR. F$SEARCH("''vardir'ENTROPY_POOL.HEX") .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%SSHD_INSTALL-F-NOSEED, PROD needs a host seed (P4) and an entropy pool (P5) made from good entropy; it does not make them. See vms/doc/install.md, The host key and entropy"
$     EXIT 2
$   ENDIF
$ ENDIF
$ logdir   = "SYS$SYSDEVICE:[''dirname'.LOG]"
$ accthome = "SYS$SYSDEVICE:[TCPIP$SSH]"
$ account  = "TCPIP$SSH"
$ me = "SSHD_INSTALL"
$ olddef = F$ENVIRONMENT("DEFAULT")
$!
$! AUTHORIZE finds SYSUAF.DAT in the DEFAULT DIRECTORY unless the logical SYSUAF is defined; from any other directory
$! it offers to CREATE A NEW FILE there. So every AUTHORIZE below runs with SET DEFAULT SYS$SYSTEM (caller's default restored).
$ IF F$TRNLNM("SYSUAF") .EQS. "" .AND. F$SEARCH("SYS$SYSTEM:SYSUAF.DAT") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOUAF, no SYS$SYSTEM:SYSUAF.DAT and no logical SYSUAF: refusing to run AUTHORIZE"
$   EXIT 2
$ ENDIF
$! The client: the commands SSH and SSHKEYGEN and their help, system-wide (SSH_CLIENT_INSTALL.COM; P6 may be DRYRUN).
$ IF F$EDIT(P1,"UPCASE") .EQS. "CLIENT" THEN GOTO client
$ IF F$EDIT(P1,"UPCASE") .EQS. "CLIENT_REMOVE" THEN GOTO client
$ IF F$EDIT(P1,"UPCASE") .EQS. "REMOVE" THEN GOTO remove
$!
$! ---- 1. checks -------------------------------------------------------------
$ dryword = ""
$ IF dry THEN dryword = " (dry run: nothing is changed)"
$ WRITE SYS$OUTPUT "''me': ''inst' port ''port', service ''service', home ''home', account ''account', uic ''uic'''dryword'"
$ IF F$STRING(F$INTEGER(port)) .NES. port .OR. F$INTEGER(port) .LT. 1 .OR. F$INTEGER(port) .GT. 65535
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-BADPORT, the port must be a number"
$   EXIT 2
$ ENDIF
$ IF .NOT. dry
$ THEN
$   IF .NOT. F$PRIVILEGE("SYSPRV") .OR. .NOT. F$PRIVILEGE("OPER")
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run this as a system manager with SYSPRV and OPER (or use DRYRUN to see the commands)"
$     EXIT 2
$   ENDIF
$ ENDIF
$ files = "''srcdir'DROPBEAR_SSHD.EXE,''sshdir'SSHKEYGEN.EXE,''vmsdir'SSHD_RUN.COM,''vmsdir'SSH_X11_SETUP.COM,''vmsdir'SSH_SCP.EXE"
$ IF .NOT. gen THEN files = files + ",''seedfile',''poolfile'"
$ i = 0
$chk: f = F$ELEMENT(i,",",files)
$ IF f .EQS. "," THEN GOTO chk_done
$ IF F$SEARCH(f) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOFILE, ''f' does not exist"
$   EXIT 2
$ ENDIF
$ i = i + 1
$ GOTO chk
$chk_done:
$ lab = 0
$ IF .NOT. gen .AND. F$EDIT(seedfile,"UPCASE") .EQS. F$EDIT(labseed,"UPCASE") THEN lab = 1
$ IF .NOT. gen .AND. F$EDIT(poolfile,"UPCASE") .EQS. F$EDIT(labpool,"UPCASE") THEN lab = 1
$ IF lab
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-LAB, the LAB host seed or pool (in the repository: PUBLIC) is being installed. Fine for a test; never for port 22."
$   IF port .EQS. "22"
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-LABPROD, refusing to install the lab host key or pool on port 22: make them with SSHKEYGEN (doc/install.md) and pass them as P4 and P5"
$     EXIT 2
$   ENDIF
$ ENDIF
$!
$! ---- 2. account ------------------------------------------------------------
$! does the account exist? (this DCL has no F$GETUAI: ask AUTHORIZE; without SYSPRV it cannot tell)
$ exists = 0
$ outf = "SYS$SCRATCH:SSHD_INSTALL.OUT"
$ DEFINE/USER SYS$OUTPUT 'outf'
$ DEFINE/USER SYS$INPUT NL:
$ SET DEFAULT SYS$SYSTEM
$ MCR AUTHORIZE SHOW 'account'
$ SET DEFAULT 'olddef'
$ DEFINE/USER SYS$ERROR NL:
$ DEFINE/USER SYS$OUTPUT NL:
$ SEARCH/OUT=NL: 'outf' "Username:"
$ IF $STATUS .EQ. 1 THEN exists = 1
$ DEFINE/USER SYS$ERROR NL:
$ DEFINE/USER SYS$OUTPUT NL:
$ SEARCH/OUT=NL: 'outf' "NOPRIV","NAOFIL"
$ IF $STATUS .EQ. 1 .AND. .NOT. dry
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, AUTHORIZE could not read SYSUAF: run this with SYSPRV"
$   DELETE/NOLOG 'outf';*
$   EXIT 2
$ ENDIF
$ IF exists
$ THEN
$   WRITE SYS$OUTPUT "account ''account' exists; leaving it unchanged. As it is:"
$   SEARCH/NOHIGHLIGHT 'outf' "Username:","UIC:","Default:","LGICMD:","Flags:"
$   SEARCH/NOHIGHLIGHT/WINDOW=(0,1) 'outf' "Authorized Privileges","Default Privileges"
$!  the directories and files get owner UIC P3: it must be the account's own, or the service cannot use them
$   uicnum = uic - "[" - "]"
$   DEFINE/USER SYS$ERROR NL:
$   DEFINE/USER SYS$OUTPUT NL:
$   SEARCH/OUT=NL: 'outf' "''uicnum'"
$   IF $STATUS .NE. 1
$   THEN
$     WRITE SYS$OUTPUT "%''me'-E-UIC, account ''account' does not have UIC ''uic'. Pass its own UIC as P3 (AUTHORIZE SHOW ''account')."
$     IF .NOT. dry
$     THEN
$       DELETE/NOLOG 'outf';*
$       EXIT 2
$     ENDIF
$   ENDIF
$   DELETE/NOLOG 'outf';*
$ ELSE
$   DELETE/NOLOG 'outf';*
$   IF pw .EQS. "" .AND. .NOT. dry
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-NOPW, give the new account's password as P2 (a site-generated one, not stored anywhere; it is never used to log in)"
$     EXIT 2
$   ENDIF
$   IF .NOT. dry
$   THEN
$     group = F$ELEMENT(0,",",F$EXTRACT(1,F$LENGTH(uic),uic))
$     WRITE SYS$OUTPUT "accounts already in UIC group [''group',*]:"
$     DEFINE/USER SYS$OUTPUT SYS$OUTPUT
$     DEFINE/USER SYS$INPUT NL:
$     SET DEFAULT SYS$SYSTEM
$     MCR AUTHORIZE SHOW/BRIEF ['group',*]
$     SET DEFAULT 'olddef'
$     IF opt .NES. "YES"
$     THEN
$       INQUIRE ok "Is UIC ''uic' unused and right for the new service account? [N]"
$       IF .NOT. ok THEN EXIT 2
$     ENDIF
$   ENDIF
$!  Default privileges NETMBX and TMPMBX only. IMPERSONATE and SYSPRV are authorized (added in step 2b) but never default: sshd enables
$!  them only inside its authentication and session-launch windows. No CMKRNL, PHY_IO, BYPASS or SECURITY.
$   authfile = "SYS$SCRATCH:SSHD_INSTALL.AUT"
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "would run AUTHORIZE: ADD ''account' /UIC=''uic' /DEVICE=SYS$SYSDEVICE: /DIRECTORY=[TCPIP$SSH] -"
$     WRITE SYS$OUTPUT "  /OWNER=""SSH VMS service"" /ACCOUNT=TCPIP /PASSWORD=<P2> /NOPWDEXPIRED -"
$     WRITE SYS$OUTPUT "  /NOINTERACTIVE /NOBATCH /NOREMOTE /NETWORK -"
$     WRITE SYS$OUTPUT "  /FLAGS=(RESTRICTED,NODISUSER,NOCAPTIVE,LOCKPWD) /LGICMD=NL: -"
$     WRITE SYS$OUTPUT "  /PRIVILEGES=(NOALL,NETMBX,TMPMBX) /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX)"
$   ELSE
$     OPEN/WRITE cmd 'authfile'
$     WRITE cmd "ADD ''account' /UIC=''uic' /DEVICE=SYS$SYSDEVICE: /DIRECTORY=[TCPIP$SSH] -"
$     WRITE cmd " /OWNER=""SSH VMS service"" /ACCOUNT=TCPIP /PASSWORD=''pw' /NOPWDEXPIRED -"
$     WRITE cmd " /NOINTERACTIVE /NOBATCH /NOREMOTE /NETWORK -"
$     WRITE cmd " /FLAGS=(RESTRICTED,NODISUSER,NOCAPTIVE,LOCKPWD) /LGICMD=NL: -"
$     WRITE cmd " /PRIVILEGES=(NOALL,NETMBX,TMPMBX) /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX)"
$     WRITE cmd "SHOW ''account'/FULL"
$     WRITE cmd "EXIT"
$     CLOSE cmd
$     DEFINE/USER SYS$INPUT 'authfile'
$     SET DEFAULT SYS$SYSTEM
$     RUN SYS$SYSTEM:AUTHORIZE
$     SET DEFAULT 'olddef'
$     DELETE/NOLOG 'authfile';*            ! the file held the password
$   ENDIF
$ ENDIF
$ pw = ""
$!
$! ---- 2b. authorize IMPERSONATE, SYSPRV and SECURITY (not default) ---------------
$! IMPERSONATE and SYSPRV: the SYSUAF password check, reading the user's authorized_keys as the user, and launching the session
$! as the user (vms/doc/authentication.md). SECURITY: reporting failed logins to VMS break-in detection ($SCAN_INTRUSION). MODIFY /PRIVILEGES adds to the list; /DEFPRIVILEGES makes sure they are not enabled by default.
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "would run AUTHORIZE: MODIFY ''account' /PRIVILEGES=(IMPERSONATE,SYSPRV,SECURITY) /DEFPRIVILEGES=(NOIMPERSONATE,NOSYSPRV,NOSECURITY)"
$ ELSE
$   authfile = "SYS$SCRATCH:SSHD_INSTALL.AUT"
$   OPEN/WRITE cmd 'authfile'
$   WRITE cmd "MODIFY ''account' /PRIVILEGES=(IMPERSONATE,SYSPRV,SECURITY) /DEFPRIVILEGES=(NOIMPERSONATE,NOSYSPRV,NOSECURITY)"
$   WRITE cmd "SHOW ''account'"
$   WRITE cmd "EXIT"
$   CLOSE cmd
$   DEFINE/USER SYS$INPUT 'authfile'
$   SET DEFAULT SYS$SYSTEM
$   RUN SYS$SYSTEM:AUTHORIZE
$   SET DEFAULT 'olddef'
$   DELETE/NOLOG 'authfile';*
$ ENDIF
$! the account's default directory must exist and be its own (the aux server rejects the connection otherwise)
$ CALL do "CREATE/DIRECTORY ''accthome' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$!
$! ---- 3. directories ----------------------------------------------------------
$ homedir = "SYS$SYSDEVICE:[000000]''dirname'.DIR"
$ CALL do "CREATE/DIRECTORY ''home' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "SET SECURITY/CLASS=FILE/ACL=((IDENTIFIER=''uic',ACCESS=READ+EXECUTE),(IDENTIFIER=''uic',OPTIONS=DEFAULT,ACCESS=READ)) ''homedir'"
$ CALL do "CREATE/DIRECTORY ''vardir' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "CREATE/DIRECTORY ''logdir' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$!
$! ---- 4. files ------------------------------------------------------------------
$! copied AFTER the ACL is in place so each file inherits the service's read access
$ CALL do "COPY/LOG ''srcdir'DROPBEAR_SSHD.EXE ''home'SSHD.EXE"
$ CALL do "COPY/LOG ''sshdir'SSHKEYGEN.EXE ''home'SSHKEYGEN.EXE"
$ CALL do "COPY/LOG ''vmsdir'SSHD_RUN.COM ''home'SSHD_RUN.COM"
$ CALL do "COPY/LOG ''vmsdir'SSH_X11_SETUP.COM ''home'SSH_X11_SETUP.COM"
$! X11 forwarding: the SSH$X11 name table (account ''uic' may write it) and the lookup block in SYS$MANAGER:SYLOGIN.COM (vms/doc/install.md).
$! The table does not survive a reboot: add   @''home'SSH_X11_SETUP TABLE ''uic'   to SYS$MANAGER:SYSTARTUP_VMS.COM.
$ CALL do "@''home'SSH_X11_SETUP INSTALL ''uic'"
$! The scp helper runs in the user's own session, so every user must be able to run it. TEST has its own copy (SSHD_RUN.COM names it), so
$! installing or updating TEST never changes what port 22 runs. REMOVE leaves the helper.
$ scpimage = "SYS$COMMON:[SYSEXE]SSH_SCP.EXE"
$ IF inst .EQS. "TEST" THEN scpimage = "SYS$COMMON:[SYSEXE]SSH_SCP_TEST.EXE"
$ CALL do "COPY/LOG ''vmsdir'SSH_SCP.EXE ''scpimage'"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''scpimage'"
$ IF gen
$ THEN
$   CALL genkeys
$   IF .NOT. $STATUS THEN EXIT 2
$ ENDIF
$ IF .NOT. gen
$ THEN
$   CALL cfg "''seedfile'" "''home'HOST_SEED.HEX"
$   CALL cfg "''poolfile'" "''vardir'ENTROPY_POOL.HEX"
$ ENDIF
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHD.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHKEYGEN.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHD_RUN.COM"
$! the host seed: the owner and the system only; the service reads it through the inherited ACE
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) ''home'HOST_SEED.HEX"
$! the pool is rewritten on every connection: it is the service account's file
$ CALL do "SET FILE/OWNER_UIC=''uic' ''vardir'ENTROPY_POOL.HEX"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) ''vardir'ENTROPY_POOL.HEX"
$ CALL do "DIRECTORY/SECURITY ''home',''vardir'"
$!
$! a lab host seed that was installed on an earlier run is kept by cfg: refuse it on port 22 here, where it is visible
$ IF port .EQS. "22" .AND. .NOT. dry
$ THEN
$   DEFINE/USER SYS$ERROR NL:
$   DEFINE/USER SYS$OUTPUT NL:
$   DIFFERENCES/OUTPUT=NL: 'home'HOST_SEED.HEX 'labseed'
$   IF $STATUS .EQ. 1
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-LABKEY, the installed HOST_SEED.HEX is the public lab key. Delete it and rerun with a real seed (P4)."
$     EXIT 2
$   ENDIF
$   DEFINE/USER SYS$ERROR NL:
$   DEFINE/USER SYS$OUTPUT NL:
$   DIFFERENCES/OUTPUT=NL: 'vardir'ENTROPY_POOL.HEX 'labpool'
$   IF $STATUS .EQ. 1
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-LABPOOL, the installed ENTROPY_POOL.HEX is still the public lab pool. Delete it and rerun with a real pool (P5)."
$     EXIT 2
$   ENDIF
$ ENDIF
$!
$! ---- 5. service --------------------------------------------------------------------
$! SET SERVICE replaces the whole record and a changed port needs a new one: delete it, make it again
$ CALL do "TCPIP DISABLE SERVICE ''service'"
$ CALL delsvc
$ CALL do "TCPIP SET SERVICE ''service' /PORT=''port' /PROTOCOL=TCP /USER_NAME=''account' /PROCESS_NAME=''procname' /FILE=''home'SSHD_RUN.COM /LIMIT=8 /LOG_OPTIONS=(ACCEPT,ERROR,EXIT_CLEANUP)"
$ CALL do "TCPIP ENABLE SERVICE ''service'"
$ IF port .EQS. "22" THEN CALL do "TCPIP SET CONFIGURATION ENABLE SERVICE ''service'"
$ CALL do "TCPIP SHOW SERVICE ''service' /FULL"
$!
$ WRITE SYS$OUTPUT "done. Next:"
$ WRITE SYS$OUTPUT "  1. TCPIP ENABLE SERVICE lasts until reboot. For port 22 this script also ran TCPIP SET CONFIGURATION ENABLE SERVICE ''service'"
$ WRITE SYS$OUTPUT "     to keep it across reboots: check with   TCPIP SHOW CONFIGURATION ENABLE SERVICE"
$ WRITE SYS$OUTPUT "  2. from a client:   ssh -p ''port' <vms-user>@<this-host>   (logs: ''logdir'SSHD_<pid>.LOG and .ERR, one pair per connection)"
$ WRITE SYS$OUTPUT "  3. X11 forwarding (ssh -X) needs the SSH$X11 table after every boot: add   @''home'SSH_X11_SETUP TABLE ''uic'   to SYS$MANAGER:SYSTARTUP_VMS.COM"
$ WRITE SYS$OUTPUT "Update the image: COPY/LOG the new DROPBEAR_SSHD.EXE over ''home'SSHD.EXE (each connection starts a fresh process)."
$ EXIT 1
$!
$client:
$ cverb = "INSTALL"
$ IF F$EDIT(P1,"UPCASE") .EQS. "CLIENT_REMOVE" THEN cverb = "REMOVE"
$ @'vmsdir'SSH_CLIENT_INSTALL 'cverb' 'P6'
$ EXIT $STATUS

$remove:
$ WRITE SYS$OUTPUT "''me': removing service ''service'" + F$FAO("!AS", F$EDIT(" (dry run)","UPCASE") * dry)
$ CALL do "TCPIP DISABLE SERVICE ''service'"
$ CALL delsvc
$ CALL do "TCPIP SET CONFIGURATION ENABLE NOSERVICE ''service'"
$ WRITE SYS$OUTPUT "the account ''account', ''home' and the files stay; delete them by hand if no longer wanted (AUTHORIZE REMOVE ''account')."
$ EXIT 1
$!
$abort:
$ SET DEFAULT 'olddef'
$ WRITE SYS$OUTPUT "''me': interrupted; some steps may have been done. It is safe to run again."
$ EXIT 2
$!
$!
$genkeys: SUBROUTINE
$ ! The host seed and the pool are already installed (checked at the start): keep them, show the host key's fingerprint.
$ keygen :== $'sshdir'SSHKEYGEN.EXE
$ WRITE SYS$OUTPUT "''home'HOST_SEED.HEX is already installed: kept. Its fingerprint:"
$ IF .NOT. dry THEN keygen -l -f 'home'HOST_SEED.HEX
$ WRITE SYS$OUTPUT "''vardir'ENTROPY_POOL.HEX is already installed: kept"
$ EXIT 1
$ENDSUBROUTINE
$!
$cfg: SUBROUTINE
$ ! P1 = source, P2 = destination: copy unless the destination already exists
$ IF F$SEARCH(P2) .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "''P2' exists: kept as it is"
$ ELSE
$   CALL do "COPY/LOG ''P1' ''P2'"
$ ENDIF
$ EXIT 1
$ENDSUBROUTINE
$!
$delsvc: SUBROUTINE
$ ! TCPIP SET NOSERVICE asks for confirmation and would wait at the terminal on every run: answer it from a file
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "would run: TCPIP SET NOSERVICE ''service'   (its confirmation prompt answered YES)"
$ ELSE
$   WRITE SYS$OUTPUT "$ TCPIP SET NOSERVICE ''service'   (its confirmation prompt answered YES)"
$   yesf = "SYS$SCRATCH:SSHD_INSTALL.YES"
$   OPEN/WRITE yes 'yesf'
$   WRITE yes "YES"
$   CLOSE yes
$   DEFINE/USER SYS$INPUT 'yesf'
$   DEFINE/USER SYS$COMMAND 'yesf'
$   TCPIP SET NOSERVICE 'service'
$   DELETE/NOLOG 'yesf';*
$ ENDIF
$ EXIT 1
$ENDSUBROUTINE
$!
$do: SUBROUTINE
$ ! P1 = a command line: run it, or only show it on a dry run
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "would run: ''P1'"
$ ELSE
$   WRITE SYS$OUTPUT "$ ''P1'"
$   'P1'
$ ENDIF
$ EXIT 1
$ENDSUBROUTINE
