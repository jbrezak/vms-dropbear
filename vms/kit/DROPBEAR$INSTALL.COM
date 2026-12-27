$! DROPBEAR$INSTALL.COM -- PCSI install command for the DROPBEAR kit.
$! Invoked by PRODUCT as @PCSI$SOURCE:[$WORK]DROPBEAR$INSTALL.COM after the
$! kit's [DROPBEAR$ROOT] files are in place.  Does what the manual
$! SSHD_INSTALL.COM + SSH_CLIENT_INSTALL.COM do for the build tree, but from
$! the installed product root and with the service-account password
$! generated on target and wiped.
$!
$! Needs a system manager: SYSPRV (AUTHORIZE, DCLTABLES), CMKRNL (INSTALL
$! REPLACE) and OPER (TCPIP SET SERVICE).  TCP/IP Services must be running.
$!
$! Layout (same as the manual installer, so a kit install converges with an
$! existing manual one):
$!   [DROPBEAR$ROOT]              the kit files (installed by PCSI)
$!   SYS$COMMON:[SYSEXE]          SSH.EXE, SSHKEYGEN.EXE, SSH_SCP.EXE (verbs)
$!   SYS$SYSDEVICE:[TCPIP$SSHD]   service home: SSHD.EXE, SSHKEYGEN.EXE,
$!                                SSHD_RUN.COM, SSH_X11_SETUP.COM,
$!                                HOST_SEED.HEX (+ .PUB); [.VAR] entropy pool;
$!                                [.LOG] per-connection logs
$!   [TCPIP$SSH]                  the service account's home (AUTHORIZED_KEYS)
$! The service account reads the home through an ACL and cannot rewrite its
$! image or procedure; a compromised connection process cannot replace them.
$! Existing HOST_SEED.HEX / ENTROPY_POOL.HEX are KEPT, never replaced.
$ SET NOON
$ ON CONTROL_Y THEN GOTO abort
$ me = "DROPBEAR$INSTALL"
$ account = "TCPIP$SSH"
$ uic = "[3655,6]"
$ service = "SSHD"
$ procname = "TCPIP$SSHD"
$ port = "22"
$ dirname = "TCPIP$SSHD"
$ home = "SYS$SYSDEVICE:[''dirname']"
$ vardir = "SYS$SYSDEVICE:[''dirname'.VAR]"
$ logdir = "SYS$SYSDEVICE:[''dirname'.LOG]"
$ accthome = "SYS$SYSDEVICE:[TCPIP$SSH]"
$ sysexe = "SYS$COMMON:[SYSEXE]"
$ dcltab = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ dclbak = "SYS$COMMON:[SYSLIB]DCLTABLES_BEFORE_SSH.EXE"
$ helplib = "SYS$COMMON:[SYSHLP]HELPLIB.HLB"
$ helplbak = "SYS$COMMON:[SYSHLP]HELPLIB_BEFORE_SSH.HLB"
$ olddef = F$ENVIRONMENT("DEFAULT")
$ WRITE SYS$OUTPUT "''me': installing DROPBEAR SSH (server + client), service ''service' port ''port'"
$!
$! ---- 0. resolve the product root -------------------------------------------
$! PCSI installed the [DROPBEAR$ROOT] file clauses; find where they landed.
$ root = ""
$ IF F$SEARCH("PCSI$DESTINATION:[DROPBEAR$ROOT]DROPBEAR_SSHD.EXE") .NES. "" THEN root = "PCSI$DESTINATION:[DROPBEAR$ROOT]"
$ IF root .EQS. ""
$ THEN
$   IF F$SEARCH("PCSI$SOURCE:[DROPBEAR$ROOT]DROPBEAR_SSHD.EXE") .NES. "" THEN root = "PCSI$SOURCE:[DROPBEAR$ROOT]"
$ ENDIF
$ IF root .EQS. ""
$ THEN
$   IF F$SEARCH("SYS$COMMON:[VMS$COMMON.DROPBEAR$ROOT]DROPBEAR_SSHD.EXE") .NES. "" THEN root = "SYS$COMMON:[VMS$COMMON.DROPBEAR$ROOT]"
$ ENDIF
$ IF root .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOROOT, cannot find the installed DROPBEAR$ROOT (no DROPBEAR_SSHD.EXE under PCSI$DESTINATION, PCSI$SOURCE or SYS$COMMON:[VMS$COMMON.DROPBEAR$ROOT])"
$   EXIT 2
$ ENDIF
$ WRITE SYS$OUTPUT "''me': product root ''root'"
$!
$! ---- 1. privileges -----------------------------------------------------------
$ IF .NOT. F$PRIVILEGE("SYSPRV") .OR. .NOT. F$PRIVILEGE("CMKRNL") .OR. .NOT. F$PRIVILEGE("OPER")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run under PRODUCT as a system manager with SYSPRV, CMKRNL and OPER"
$   EXIT 2
$ ENDIF
$!
$! ---- 2. client: images, verbs, help -----------------------------------------
$! (SSH_CLIENT_INSTALL.COM semantics; images are already in the root.)
$ CALL do "COPY/LOG ''root'SSH.EXE ''sysexe'SSH.EXE"
$ CALL do "COPY/LOG ''root'SSHKEYGEN.EXE ''sysexe'SSHKEYGEN.EXE"
$ CALL do "COPY/LOG ''root'SSH_SCP.EXE ''sysexe'SSH_SCP.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''sysexe'SSH.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''sysexe'SSHKEYGEN.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''sysexe'SSH_SCP.EXE"
$! The commands: a new DCLTABLES.EXE with both verbs added (the CLDs name
$! SYS$SYSTEM:SSH.EXE and SYS$SYSTEM:SSHKEYGEN.EXE).  The backup is made
$! once: a rerun (or upgrade) must not overwrite it with an already-merged
$! table.
$ IF F$SEARCH("''dclbak'") .EQS. ""
$ THEN
$   CALL do "COPY ''dcltab' ''dclbak'"
$ ELSE
$   WRITE SYS$OUTPUT "''dclbak' exists: kept (not re-copied)"
$ ENDIF
$ CALL do "SET COMMAND ''root'SSH.CLD /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL do "SET COMMAND ''root'SSHKEYGEN.CLD /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ CALL do "INSTALL REPLACE ''dcltab'"
$! The help.
$ IF F$SEARCH("''helplbak'") .EQS. ""
$ THEN
$   CALL do "COPY ''helplib' ''helplbak'"
$ ELSE
$   WRITE SYS$OUTPUT "''helplbak' exists: kept (not re-copied)"
$ ENDIF
$ CALL do "LIBRARY/REPLACE/HELP ''helplib' ''root'SSH.HLP"
$ CALL do "LIBRARY/REPLACE/HELP ''helplib' ''root'SSHKEYGEN.HLP"
$!
$! ---- 3. service account ------------------------------------------------------
$! does the account exist? (this DCL has no F$GETUAI: ask AUTHORIZE; without
$! SYSPRV it cannot tell)
$ IF F$TRNLNM("SYSUAF") .EQS. "" .AND. F$SEARCH("SYS$SYSTEM:SYSUAF.DAT") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOUAF, no SYS$SYSTEM:SYSUAF.DAT and no logical SYSUAF: refusing to run AUTHORIZE"
$   EXIT 2
$ ENDIF
$ exists = 0
$ nopriv = 0
$ uicseen = 0
$ outf = "SYS$SCRATCH:DROPBEAR$INSTALL.OUT"
$ IF F$SEARCH(outf) .NES. "" THEN DELETE/NOLOG 'outf';*
$ DEFINE/USER SYS$OUTPUT 'outf'
$ DEFINE/USER SYS$INPUT NL:
$ SET DEFAULT SYS$SYSTEM
$ MCR AUTHORIZE SHOW 'account'
$ SET DEFAULT 'olddef'
$ DEFINE/USER SYS$ERROR NL:
$ DEFINE/USER SYS$OUTPUT NL:
$!  Parse the report by scanning it (the EMACS pattern, measured on OpenVMS VAX V7.3
$!  2026-12-17: the post-SEARCH $STATUS is a "%X..." string whose found /
$!  no-match distinction cannot be trusted, so no SEARCH $STATUS here).
$ uicnum = uic - "[" - "]"
$ OPEN/READ ain 'outf'
$ard: READ/END_OF_FILE=ardone ain aline
$ IF F$LOCATE("Username:", aline) .LT. F$LENGTH(aline) THEN exists = 1
$ IF F$LOCATE("NOPRIV", aline) .LT. F$LENGTH(aline) THEN nopriv = 1
$ IF F$LOCATE("NAOFIL", aline) .LT. F$LENGTH(aline) THEN nopriv = 1
$ IF F$LOCATE(''uicnum, aline) .LT. F$LENGTH(aline) THEN uicseen = 1
$ GOTO ard
$ardone:
$ CLOSE ain
$ IF nopriv
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, AUTHORIZE could not read SYSUAF: run under PRODUCT as a system manager with SYSPRV"
$   DELETE/NOLOG 'outf';*
$   EXIT 2
$ ENDIF
$ IF exists
$ THEN
$   WRITE SYS$OUTPUT "account ''account' exists; leaving it unchanged. As it is:"
$   SEARCH/NOHIGHLIGHT 'outf' "Username:","UIC:","Default:","LGICMD:","Flags:"
$   SEARCH/NOHIGHLIGHT/WINDOW=(0,1) 'outf' "Authorized Privileges","Default Privileges"
$!  the directories and files get owner UIC: it must be the account's own, or
$!  the service cannot use them
$   IF .NOT. uicseen
$   THEN
$     WRITE SYS$OUTPUT "%''me'-E-UIC, account ''account' does not have UIC ''uic'. Remove and reinstall, or align the directories to the account's own UIC."
$     DELETE/NOLOG 'outf';*
$     EXIT 2
$   ENDIF
$   DELETE/NOLOG 'outf';*
$ ELSE
$   DELETE/NOLOG 'outf';*
$   group = F$ELEMENT(0,",",F$EXTRACT(1,F$LENGTH(uic),uic))
$   WRITE SYS$OUTPUT "creating account ''account' (UIC ''uic'); no interactive, batch or remote login"
$   WRITE SYS$OUTPUT "accounts already in UIC group [''group',*]:"
$   DEFINE/USER SYS$OUTPUT SYS$OUTPUT
$   DEFINE/USER SYS$INPUT NL:
$   SET DEFAULT SYS$SYSTEM
$   MCR AUTHORIZE SHOW/BRIEF ['group',*]
$   SET DEFAULT 'olddef'
$!  The password is generated on target from an SSHKEYGEN entropy draw and
$!  wiped: the account never logs in (LOCKPWD, no interactive/batch/remote),
$!  so this is not a secret -- AUTHORIZE simply must not store an empty one.
$   pwfile = "SYS$SCRATCH:DROPBEAR$INSTALL_PW.HEX"
$   IF F$SEARCH(pwfile) .NES. "" THEN DELETE/ERASE/NOLOG 'pwfile';*
$ pwgen :== $'sysexe'SSHKEYGEN.EXE
$   WRITE SYS$OUTPUT "$ pwgen -n ''pwfile'"
$   pwgen -n 'pwfile'
$   IF F$SEARCH(pwfile) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-KEYGEN, SSHKEYGEN did not make the password entropy"
$     EXIT 2
$   ENDIF
$   OPEN/READ pwin 'pwfile'
$   READ/END_OF_FILE=pwdone pwin pwline
$   CLOSE pwin
$pwdone:
$   pw = ""
$   IF F$LENGTH(pwline) .GE. 52
$   THEN
$     pw = F$EXTRACT(1,8,pwline) + F$EXTRACT(45,8,pwline)
$   ELSE
$     IF F$LENGTH(pwline) .GE. 16 THEN pw = F$EXTRACT(1,16,pwline)
$   ENDIF
$   IF pw .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-PW, could not derive a password from the entropy draw"
$     DELETE/ERASE/NOLOG 'pwfile';*
$     EXIT 2
$   ENDIF
$   authfile = "SYS$SCRATCH:DROPBEAR$INSTALL.AUT"
$   IF F$SEARCH(authfile) .NES. "" THEN DELETE/NOLOG 'authfile';*
$   OPEN/WRITE cmd 'authfile'
$   WRITE cmd "ADD ''account' /UIC=''uic' /DEVICE=SYS$SYSDEVICE: /DIRECTORY=[TCPIP$SSH] -"
$   WRITE cmd " /OWNER=""SSH VMS service"" /ACCOUNT=TCPIP /PASSWORD=''pw' /NOPWDEXPIRED -"
$   WRITE cmd " /NOINTERACTIVE /NOBATCH /NOREMOTE /NETWORK -"
$   WRITE cmd " /FLAGS=(RESTRICTED,NODISUSER,NOCAPTIVE,LOCKPWD) /LGICMD=NL: -"
$   WRITE cmd " /PRIVILEGES=(NOALL,NETMBX,TMPMBX) /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX)"
$   WRITE cmd "SHOW ''account'/FULL"
$   WRITE cmd "EXIT"
$   CLOSE cmd
$   DEFINE/USER SYS$INPUT 'authfile'
$   SET DEFAULT SYS$SYSTEM
$   RUN SYS$SYSTEM:AUTHORIZE
$   SET DEFAULT 'olddef'
$   DELETE/NOLOG 'authfile';*            ! the file held the password
$   DELETE/ERASE/NOLOG 'pwfile';*        ! and so did this one
$ ENDIF
$!  IMPERSONATE, SYSPRV and SECURITY authorized (not default): the SYSUAF
$!  password check, reading the user's authorized_keys as the user, launching
$!  the session as the user, and reporting failed logins to VMS break-in
$!  detection.  MODIFY /PRIVILEGES adds; /DEFPRIVILEGES keeps them off by
$!  default.  Idempotent, so it runs on every install.  A leftover file from
$!  an interrupted run is erased first (it would hold a password).
$ IF F$SEARCH("SYS$SCRATCH:DROPBEAR$INSTALL.AUT") .NES. "" THEN DELETE/NOLOG SYS$SCRATCH:DROPBEAR$INSTALL.AUT;*
$ authfile = "SYS$SCRATCH:DROPBEAR$INSTALL.AUT"
$ OPEN/WRITE cmd 'authfile'
$ WRITE cmd "MODIFY ''account' /PRIVILEGES=(IMPERSONATE,SYSPRV,SECURITY) /DEFPRIVILEGES=(NOIMPERSONATE,NOSYSPRV,NOSECURITY)"
$ WRITE cmd "SHOW ''account'"
$ WRITE cmd "EXIT"
$ CLOSE cmd
$ DEFINE/USER SYS$INPUT 'authfile'
$ SET DEFAULT SYS$SYSTEM
$ RUN SYS$SYSTEM:AUTHORIZE
$ SET DEFAULT 'olddef'
$ DELETE/NOLOG 'authfile';*
$! the account's default directory must exist and be its own (the aux server
$! rejects the connection otherwise)
$ CALL do "CREATE/DIRECTORY ''accthome' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$!
$! ---- 4. directories ----------------------------------------------------------
$ homedir = "SYS$SYSDEVICE:[000000]''dirname'.DIR"
$ CALL do "CREATE/DIRECTORY ''home' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "SET SECURITY/CLASS=FILE/ACL=((IDENTIFIER=''uic',ACCESS=READ+EXECUTE),(IDENTIFIER=''uic',OPTIONS=DEFAULT,ACCESS=READ)) ''homedir'"
$ CALL do "CREATE/DIRECTORY ''vardir' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "CREATE/DIRECTORY ''logdir' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$!
$! ---- 5. files ------------------------------------------------------------------
$! copied AFTER the ACL is in place so each file inherits the service's read
$! access.  SSHD.EXE is copied (a new version) on every run: each connection
$! starts a fresh process from the home image, so an upgrade needs no restart.
$ CALL do "COPY/LOG ''root'DROPBEAR_SSHD.EXE ''home'SSHD.EXE"
$ CALL do "COPY/LOG ''root'SSHKEYGEN.EXE ''home'SSHKEYGEN.EXE"
$ CALL do "COPY/LOG ''root'SSHD_RUN.COM ''home'SSHD_RUN.COM"
$ CALL do "COPY/LOG ''root'SSH_X11_SETUP.COM ''home'SSH_X11_SETUP.COM"
$! X11 forwarding: the SSH$X11 name table and the lookup block in
$! SYS$MANAGER:SYLOGIN.COM (the old file is saved).  The table does not
$! survive a reboot: add   @''home'SSH_X11_SETUP TABLE ''uic'   to
$! SYS$MANAGER:SYSTARTUP_VMS.COM.
$ CALL do "@''home'SSH_X11_SETUP INSTALL ''uic'"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHD.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHKEYGEN.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SSHD_RUN.COM"
$!
$! ---- 6. host key and entropy pool (never shipped; kept on rerun) -------------
$ CALL genkeys
$ IF .NOT. $STATUS THEN EXIT 2
$!
$! ---- 7. service ------------------------------------------------------------------
$! SET SERVICE replaces the whole record and a changed port needs a new one:
$! delete it, make it again
$! Only stop and delete a service that exists: on a first install (or after the
$! previous product's remove) DISABLE and SET NOSERVICE would print
$! %TCPIP-E-STOPERROR / -SERVERROR "record not found" for nothing.
$ svcf = "SYS$SCRATCH:DROPBEAR$SVC.TMP"
$ IF F$SEARCH(svcf) .NES. "" THEN DELETE/NOLOG 'svcf';*
$ TCPIP SHOW SERVICE /OUTPUT='svcf'
$ hasSvc = 0
$ IF F$SEARCH(svcf) .NES. ""
$ THEN
$   OPEN/READ svcin 'svcf'
$svcloop:
$   READ/END_OF_FILE=svcdone svcin svcline
$   IF F$ELEMENT(0, " ", F$EDIT(svcline, "COMPRESS,TRIM")) .EQS. service THEN hasSvc = 1
$   GOTO svcloop
$svcdone:
$   CLOSE svcin
$   DELETE/NOLOG 'svcf';*
$ ENDIF
$ IF hasSvc
$ THEN
$   CALL do "TCPIP DISABLE SERVICE ''service'"
$   CALL delsvc
$ ELSE
$   WRITE SYS$OUTPUT "note: service ''service' is not defined yet; it is created below"
$ ENDIF
$ CALL do "TCPIP SET SERVICE ''service' /PORT=''port' /PROTOCOL=TCP /USER_NAME=''account' /PROCESS_NAME=''procname' /FILE=''home'SSHD_RUN.COM /LIMIT=8 /LOG_OPTIONS=(ACCEPT,ERROR,EXIT_CLEANUP)"
$ CALL do "TCPIP ENABLE SERVICE ''service'"
$! Persist the enable: add only if the configuration's enable list does not
$! already have it.  Re-adding an existing entry fails with
$! %TCPIP-E-CONFIGERROR / -SYSTEM-F-BADPARAM (measured on V7.3 + TCPIP V5.1-15,
$! every re-install/upgrade where the entry survived).
$! SET NOON keeps the procedure going, so this is only log noise -- but
$! scary-looking noise, so check first.  SHOW /OUTPUT captures the list to a
$! file; the comma-padded " NAME," token match finds the service at the
$! start, middle or end of the list.
$! The token is built by concatenation: the two-quote symbol form inside a
$! double-quoted string (" ''service''") appends a stray quote to the
$! value (measured on V7.3 + TCPIP V5.1-15 -- the guard then searched for
$! " SSHD'" and reported the entry absent on every upgrade, because the
$! standalone tests hardcoded " SSHD," and never exercised the symbol
$! form).
$ cfgf = "SYS$SCRATCH:DROPBEAR$INSTALL.CFG"
$ IF F$SEARCH(cfgf) .NES. "" THEN DELETE/NOLOG 'cfgf';*
$ TCPIP SHOW CONFIGURATION ENABLE SERVICE /OUTPUT='cfgf'
$ tok = " " + service + ","
$ inCfg = 0
$ IF F$SEARCH(cfgf) .NES. ""
$ THEN
$   OPEN/READ cfg 'cfgf'
$cfgloop:
$   READ/END_OF_FILE=cfgdone cfg line
$   IF F$LOCATE(tok, " "+line+",") .LT. F$LENGTH(" "+line+",") THEN inCfg = 1
$   GOTO cfgloop
$cfgdone:
$   CLOSE cfg
$   DELETE/NOLOG 'cfgf';*
$ ENDIF
$ IF inCfg
$ THEN
$   WRITE SYS$OUTPUT "note: ''service' is already enabled in the configuration; left as is"
$ ELSE
$   CALL do "TCPIP SET CONFIGURATION ENABLE SERVICE ''service'"
$ ENDIF
$ CALL do "TCPIP SHOW SERVICE ''service' /FULL"
$!
$! ---- 8. the installing user's client entropy pool ------------------------------
$! The SSH client fails closed without its own pool ([login].SSH]RANDOM.DAT);
$! the installer seeds it for the user who runs the install.  Other users seed
$! their own (DROPBEAR_INSTALL.TXT: Client entropy pool).  Existing pools are
$! kept, never replaced.
$ clilog = F$TRNLNM("SYS$LOGIN")
$ clid = ""
$ IF clilog .NES. ""
$ THEN
$   IF F$EXTRACT(F$LENGTH(clilog) - 1, 1, clilog) .EQS. "]"
$   THEN
$     clid = F$EXTRACT(0, F$LENGTH(clilog) - 1, clilog)
$   ENDIF
$ ENDIF
$ IF clid .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "note: SYS$LOGIN is not set or does not end in ']' -- no client pool seeded (see DROPBEAR_INSTALL.TXT)"
$ ELSE
$   CALL do "CREATE/DIRECTORY ''clid'.SSH]"
$   clifile = "''clid'.SSH]RANDOM.DAT"
$   IF F$SEARCH(clifile) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, seeding the client entropy pool ''clifile' from VMS state: bootstrap quality, WEAK. Replace it, see DROPBEAR_INSTALL.TXT"
$     keygen :== $'home'SSHKEYGEN.EXE
$     keygen -n 'clifile'
$   ENDIF
$   IF F$SEARCH(clifile) .NES. ""
$   THEN
$     CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''clifile'"
$   ENDIF
$   IF F$SEARCH(clifile) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-W-CLIENTPOOL, no pool at ''clifile'; the SSH client needs one (see DROPBEAR_INSTALL.TXT)"
$   ENDIF
$ ENDIF
$!
$! ---- 9. IVP ----------------------------------------------------------------------
$ ivp = 1
$ IF F$SEARCH("''home'SSHD.EXE") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'SSHD_RUN.COM") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''sysexe'SSH.EXE") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'HOST_SEED.HEX") .EQS. "" THEN ivp = 0
$ IF .NOT. ivp
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-IVP, an expected file is missing; see the steps above"
$ ELSE
$   WRITE SYS$OUTPUT "''me'-I-IVP, images, procedure and host key are in place"
$ ENDIF
$ WRITE SYS$OUTPUT "done. Next:"
$ WRITE SYS$OUTPUT "  1. RECORD the host key fingerprint printed above and give it to users over a channel other than SSH."
$ WRITE SYS$OUTPUT "  2. TCPIP ENABLE SERVICE lasts until reboot; port 22 also ran TCPIP SET CONFIGURATION ENABLE SERVICE ''service' to keep it across reboots."
$ WRITE SYS$OUTPUT "  3. from a client:   ssh -p ''port' <vms-user>@<host>   (logs: ''logdir'SSHD_<pid>.LOG and .ERR, one pair per connection)"
$ WRITE SYS$OUTPUT "  4. X11 forwarding (ssh -X) needs the SSH$X11 table after every boot: add   @''home'SSH_X11_SETUP TABLE ''uic'   to SYS$MANAGER:SYSTARTUP_VMS.COM"
$ WRITE SYS$OUTPUT "  5. other users seed their own client pool before using SSH -- DROPBEAR_INSTALL.TXT: Client entropy pool."
$ WRITE SYS$OUTPUT "Update the image: reinstall this kit, or COPY a new DROPBEAR_SSHD.EXE over ''home'SSHD.EXE (each connection starts a fresh process)."
$ EXIT 1
$!
$abort:
$ SET DEFAULT 'olddef'
$ WRITE SYS$OUTPUT "''me': interrupted; some steps may have been done. It is safe to run again."
$ EXIT 2
$!
$do: SUBROUTINE
$ WRITE SYS$OUTPUT "$ ''P1'"
$ 'P1'
$ EXIT 1
$ENDSUBROUTINE
$!
$genkeys: SUBROUTINE
$! Make what is not installed yet: the host seed (and .PUB) and the entropy
$! pool, from SSHKEYGEN -n (the sshd RNG seeded by VMS state: bootstrap
$! quality, say so).  Files that are already installed are kept.
$ need_seed = (F$SEARCH("''home'HOST_SEED.HEX") .EQS. "")
$ need_pool = (F$SEARCH("''vardir'ENTROPY_POOL.HEX") .EQS. "")
$ keygen :== $'home'SSHKEYGEN.EXE
$ cmt = F$GETSYI("NODENAME") + " host key"
$ IF need_seed .OR. need_pool THEN CALL weakwarn
$ IF .NOT. need_seed
$ THEN
$   WRITE SYS$OUTPUT "''home'HOST_SEED.HEX is already installed: kept. Its fingerprint:"
$   keygen -l -f 'home'HOST_SEED.HEX
$ ENDIF
$ IF .NOT. need_pool THEN WRITE SYS$OUTPUT "''vardir'ENTROPY_POOL.HEX is already installed: kept"
$ tmpent  = "SYS$SCRATCH:DROPBEAR$INSTALL_ENT.HEX"
$ tmpseed = "SYS$SCRATCH:DROPBEAR$INSTALL_SEED.HEX"
$ tmppub  = "SYS$SCRATCH:DROPBEAR$INSTALL_SEED.PUB"
$ tmppool = "SYS$SCRATCH:DROPBEAR$INSTALL_POOL.HEX"
$ CALL wipe "''tmpent'"
$ CALL wipe "''tmpseed'"
$ CALL wipe "''tmppub'"
$ CALL wipe "''tmppool'"
$ IF need_seed
$ THEN
$   WRITE SYS$OUTPUT "making the host key (bootstrap entropy: VMS process, clock and timing state)"
$   keygen -n 'tmpent'
$   keygen -f 'tmpseed' -e 'tmpent' "-C" "''cmt'"
$   CALL wipe "''tmpent'"
$   IF F$SEARCH(tmpseed) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-KEYGEN, SSHKEYGEN did not make the host seed"
$     CALL wipe "''tmppub'"
$     EXIT 2
$   ENDIF
$   CALL do "COPY/LOG ''tmpseed' ''home'HOST_SEED.HEX"
$   IF F$SEARCH(tmppub) .NES. "" THEN CALL do "COPY/LOG ''tmppub' ''home'HOST_SEED.PUB"
$   WRITE SYS$OUTPUT "RECORD THIS FINGERPRINT (give it to users over a channel other than SSH): see the 256 SHA256 line above"
$   keygen -l -f 'home'HOST_SEED.HEX
$ ENDIF
$ IF need_pool
$ THEN
$   keygen -n 'tmppool'
$   IF F$SEARCH(tmppool) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-KEYGEN, SSHKEYGEN did not make the entropy pool"
$     CALL wipe "''tmpseed'"
$     CALL wipe "''tmppub'"
$     EXIT 2
$   ENDIF
$   CALL do "COPY/LOG ''tmppool' ''vardir'ENTROPY_POOL.HEX"
$ ENDIF
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) ''home'HOST_SEED.HEX"
$ IF F$SEARCH("''home'HOST_SEED.PUB") .NES. ""
$ THEN
$   CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'HOST_SEED.PUB"
$ ENDIF
$ CALL do "SET FILE/OWNER_UIC=''uic' ''vardir'ENTROPY_POOL.HEX"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) ''vardir'ENTROPY_POOL.HEX"
$ CALL wipe "''tmpseed'"
$ CALL wipe "''tmppub'"
$ CALL wipe "''tmppool'"
$ CALL do "DIRECTORY/SECURITY ''home',''vardir'"
$ EXIT 1
$ENDSUBROUTINE
$!
$weakwarn: SUBROUTINE
$! Loud, never interactive: the install must stay unattended.
$ WRITE SYS$OUTPUT ""
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, ******************************************************************"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, WARNING: the host key and/or entropy pool are being made HERE from"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, VMS system counters, the clock and timing jitter. That is BOOTSTRAP"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, QUALITY ONLY and WEAK on an emulated machine. VMS has no random device."
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, For anything that matters, make a 32-byte host seed and a 44-byte pool"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, from /dev/urandom on another machine, move them over a protected"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, channel, and install them (see DROPBEAR_INSTALL.TXT: The host key and"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, entropy). Existing files are kept, so do this BEFORE the install, or"
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, delete the generated ones afterwards and replace them."
$ WRITE SYS$OUTPUT "%DROPBEAR-W-WEAKENT, ******************************************************************"
$ WRITE SYS$OUTPUT ""
$ EXIT 1
$ENDSUBROUTINE
$!
$delsvc: SUBROUTINE
$! TCPIP SET NOSERVICE asks for confirmation; /NOCONFIRM suppresses the
$! prompt (measured on V7.3 + TCPIP V5.1-15).  The
$! previous answer-from-a-file trick (SYS$INPUT/SYS$COMMAND to a scratch
$! file) only feeds the prompt when no other TCPIP command runs between
$! the defines and this one: with any TCPIP command in between the prompt
$! waits at the terminal forever (measured the same day -- five
$! hang/no-hang data points all follow that rule, and the kit's own
$! install calls DISABLE right before delsvc).  /NOCONFIRM has no such
$! context sensitivity, so the file trick is gone.
$ WRITE SYS$OUTPUT "$ TCPIP SET NOSERVICE ''service' /NOCONFIRM"
$ TCPIP SET NOSERVICE 'service' /NOCONFIRM
$ EXIT 1
$ENDSUBROUTINE
$!
$wipe: SUBROUTINE
$! P1 = a temporary file: erase every version if it exists
$ IF F$SEARCH(P1) .NES. "" THEN DELETE/ERASE/NOLOG 'P1';*
$ EXIT 1
$ENDSUBROUTINE
