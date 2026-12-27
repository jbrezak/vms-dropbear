$! DROPBEAR$REMOVE.COM -- PCSI remove command for the DROPBEAR kit.
$! Installed to SYS$UPDATE by the kit; PRODUCT runs it on REMOVE.
$!
$! Removes the service, the SSH/SSHKEYGEN verbs and their help, and the
$! client images from SYS$COMMON:[SYSEXE] (SSH_CLIENT_INSTALL REMOVE
$! semantics).  What stays, by design (SSHD_INSTALL REMOVE semantics): the
$! service account TCPIP$SSH, its home, [TCPIP$SSHD] with the installed
$! images, the host key (HOST_SEED.HEX) and the entropy pool -- delete them
$! by hand if no longer wanted (AUTHORIZE REMOVE TCPIP$SSH).  The scp
$! helper SSH_SCP.EXE also stays (the manual installer leaves it).
$! Self-contained: it reads nothing from the product root, which PRODUCT
$! may already have deleted.
$ SET NOON
$ me = "DROPBEAR$REMOVE"
$ sysexe = "SYS$COMMON:[SYSEXE]"
$ dcltab = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ helplib = "SYS$COMMON:[SYSHLP]HELPLIB.HLB"
$ WRITE SYS$OUTPUT "''me': removing the DROPBEAR SSH service, verbs and client images"
$ IF .NOT. F$PRIVILEGE("SYSPRV") .OR. .NOT. F$PRIVILEGE("CMKRNL") .OR. .NOT. F$PRIVILEGE("OPER")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run under PRODUCT as a system manager with SYSPRV, CMKRNL and OPER"
$   EXIT 2
$ ENDIF
$!
$! 1. the service
$ WRITE SYS$OUTPUT "$ TCPIP DISABLE SERVICE SSHD"
$ TCPIP DISABLE SERVICE SSHD
$! /NOCONFIRM suppresses the deletion confirmation (measured on
$! V7.3 + TCPIP V5.1-15).  The previous SYS$INPUT/SYS$COMMAND
$! answer-from-a-file trick only feeds the prompt when no other TCPIP
$! command runs in between; with one in between the prompt waits at the
$! terminal forever (measured the same day).  /NOCONFIRM is context-proof.
$ WRITE SYS$OUTPUT "$ TCPIP SET NOSERVICE SSHD /NOCONFIRM"
$ TCPIP SET NOSERVICE SSHD /NOCONFIRM
$! Take it out of the configuration's enable list only if it is listed:
$! removing an entry that is not there fails with %TCPIP-E-CONFIGERROR /
$! -TCPIP-E-INVPARM / -RMS-E-RNF (measured on V7.3 +
$! TCPIP V5.1-15).  Same comma-padded " NAME," token match as the install
$! side.
$ WRITE SYS$OUTPUT "$ TCPIP SHOW CONFIGURATION ENABLE SERVICE /OUTPUT=...  (is SSHD listed?)"
$ cfgf = "SYS$SCRATCH:DROPBEAR$REMOVE.CFG"
$ IF F$SEARCH(cfgf) .NES. "" THEN DELETE/NOLOG 'cfgf';*
$ TCPIP SHOW CONFIGURATION ENABLE SERVICE /OUTPUT='cfgf'
$ inCfg = 0
$ IF F$SEARCH(cfgf) .NES. ""
$ THEN
$   OPEN/READ cfg 'cfgf'
$cfgloop:
$   READ/END_OF_FILE=cfgdone cfg line
$   IF F$LOCATE(" SSHD,", " "+line+",") .LT. F$LENGTH(" "+line+",") THEN inCfg = 1
$   GOTO cfgloop
$cfgdone:
$   CLOSE cfg
$   DELETE/NOLOG 'cfgf';*
$ ENDIF
$ IF inCfg
$ THEN
$   WRITE SYS$OUTPUT "$ TCPIP SET CONFIGURATION ENABLE NOSERVICE SSHD"
$   TCPIP SET CONFIGURATION ENABLE NOSERVICE SSHD
$ ELSE
$   WRITE SYS$OUTPUT "note: SSHD is not enabled in the configuration; nothing to remove"
$ ENDIF
$!
$! 2. the verbs and help
$ WRITE SYS$OUTPUT "$ SET COMMAND /DELETE=SSH /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ SET COMMAND /DELETE=SSH /TABLES='dcltab' /OUTPUT='dcltab'
$ WRITE SYS$OUTPUT "$ SET COMMAND /DELETE=SSHKEYGEN /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ SET COMMAND /DELETE=SSHKEYGEN /TABLES='dcltab' /OUTPUT='dcltab'
$ WRITE SYS$OUTPUT "$ INSTALL REPLACE ''dcltab'"
$ INSTALL REPLACE 'dcltab'
$ WRITE SYS$OUTPUT "$ LIBRARY/DELETE=SSH/HELP ''helplib'"
$ LIBRARY/DELETE=SSH/HELP 'helplib'
$ WRITE SYS$OUTPUT "$ LIBRARY/DELETE=SSHKEYGEN/HELP ''helplib'"
$ LIBRARY/DELETE=SSHKEYGEN/HELP 'helplib'
$!
$! 3. the client images (the scp helper stays, as the manual installer leaves it)
$ WRITE SYS$OUTPUT "$ DELETE/LOG ''sysexe'SSH.EXE;*,''sysexe'SSHKEYGEN.EXE;*"
$ DELETE/LOG 'sysexe'SSH.EXE;*,'sysexe'SSHKEYGEN.EXE;*
$!
$! 4. the X11 SYLOGIN block.  If the kit's setup procedure is still around,
$! use it (it also takes the name tables down).  PRODUCT may have deleted
$! the root files before this runs, so strip the block inline otherwise --
$! the same marker-delimited read-rewrite the setup procedure wrote (the
$! EMACS STRIP_HOOK pattern).
$ root = ""
$ IF F$SEARCH("PCSI$DESTINATION:[DROPBEAR$ROOT]SSH_X11_SETUP.COM") .NES. "" THEN root = "PCSI$DESTINATION:[DROPBEAR$ROOT]"
$ IF root .EQS. ""
$ THEN
$   IF F$SEARCH("PCSI$SOURCE:[DROPBEAR$ROOT]SSH_X11_SETUP.COM") .NES. "" THEN root = "PCSI$SOURCE:[DROPBEAR$ROOT]"
$ ENDIF
$ IF root .EQS. ""
$ THEN
$   IF F$SEARCH("SYS$COMMON:[VMS$COMMON.DROPBEAR$ROOT]SSH_X11_SETUP.COM") .NES. "" THEN root = "SYS$COMMON:[VMS$COMMON.DROPBEAR$ROOT]"
$ ENDIF
$ IF root .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "$ @''root'SSH_X11_SETUP REMOVE"
$   @'root'SSH_X11_SETUP REMOVE [3655,6]
$ ELSE
$   b_begin = "$! BEGIN SSH X11 (SSH_X11_SETUP.COM)"
$   b_end   = "$! END SSH X11"
$   sylogin = F$SEARCH("SYS$MANAGER:SYLOGIN.COM")
$   IF sylogin .NES. ""
$   THEN
$     sylogin = F$PARSE(sylogin,,,"DEVICE") + F$PARSE(sylogin,,,"DIRECTORY") + F$PARSE(sylogin,,,"NAME") + F$PARSE(sylogin,,,"TYPE")
$     OPEN/READ xin 'sylogin'
$     found = 0
$xrd: READ/END_OF_FILE=xdone xin line
$     IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN found = 1
$     GOTO xrd
$xdone:
$     CLOSE xin
$     IF found
$     THEN
$       COPY/LOG 'sylogin' 'sylogin'_BEFORE_SSH_X11_REMOVE
$       OPEN/READ xin 'sylogin'
$       OPEN/WRITE xout 'sylogin'_TMPX11
$       skip = 0
$xrd2: READ/END_OF_FILE=xdone2 xin line
$       IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN skip = 1
$       IF .NOT. skip THEN WRITE xout line
$       IF skip .AND. F$EXTRACT(0,F$LENGTH(b_end),line) .EQS. b_end THEN skip = 0
$       GOTO xrd2
$xdone2:
$       CLOSE xin
$       CLOSE xout
$       RENAME/LOG 'sylogin'_TMPX11 'sylogin'
$       SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'sylogin'
$       WRITE SYS$OUTPUT "''me': SSH X11 block taken out of ''sylogin' (the old file is ''sylogin'_BEFORE_SSH_X11_REMOVE)"
$     ENDIF
$   ENDIF
$   IF F$TRNLNM("SSH$X11","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN DEASSIGN/TABLE_NAME=LNM$SYSTEM_DIRECTORY SSH$X11
$   IF F$TRNLNM("SSH$FAIL","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN DEASSIGN/TABLE_NAME=LNM$SYSTEM_DIRECTORY SSH$FAIL
$ ENDIF
$!
$ WRITE SYS$OUTPUT "''me': the service, verbs, help and client images are removed. The account"
$ WRITE SYS$OUTPUT "  TCPIP$SSH, its home, [TCPIP$SSHD] (images, host key, entropy pool) and"
$ WRITE SYS$OUTPUT "  SSH_SCP.EXE stay; delete them by hand if no longer wanted"
$ WRITE SYS$OUTPUT "  (AUTHORIZE REMOVE TCPIP$SSH)."
$ EXIT 1
