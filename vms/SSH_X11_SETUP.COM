$! SSH_X11_SETUP.COM - X11 forwarding support for the sshd (vms/doc/usage.md, X11).
$!   @SSH_X11_SETUP INSTALL   create the SSH$X11 name table and add the lookup block to SYS$MANAGER:SYLOGIN.COM
$!   @SSH_X11_SETUP TABLE     only (re)create the name table: put this in SYS$MANAGER:SYSTARTUP_VMS.COM (the table does not survive a reboot)
$!   @SSH_X11_SETUP REMOVE    take the block out of SYLOGIN.COM and delete the table
$!   @SSH_X11_SETUP CHECK     show what is in place
$! P2 = the service account's UIC identifier (default [3655,6], TCPIP$SSH). Run as a system manager (SYSPRV).
$! sshd publishes "127.0.0.1:n.s" for the session's terminal in the table SSH$X11 (never the cookie); the SYLOGIN block reads it and defines
$! DECW$DISPLAY for the job. The block is delimited by the marker lines below, so INSTALL and REMOVE are repeatable; SYLOGIN.COM is saved first.
$ SET NOON
$ me = "SSH_X11_SETUP"
$ verb = F$EDIT(P1,"UPCASE")
$ IF verb .EQS. "" THEN verb = "CHECK"
$ uic = P2
$ IF uic .EQS. "" THEN uic = "[3655,6]"
$ sylogin = "SYS$MANAGER:SYLOGIN.COM"
$! SYS$MANAGER is a search list (SYS$SPECIFIC then SYS$COMMON): work on the file that is really found, in its own directory, so a copy is never created in front of it
$ found_file = F$SEARCH(sylogin)
$ IF found_file .NES. ""
$ THEN
$   sylogin = F$PARSE(found_file,,,"DEVICE") + F$PARSE(found_file,,,"DIRECTORY") + F$PARSE(found_file,,,"NAME") + F$PARSE(found_file,,,"TYPE")
$ ENDIF
$ stmp = F$PARSE(sylogin,,,"DEVICE") + F$PARSE(sylogin,,,"DIRECTORY") + "SYLOGIN_NEW_SSH_X11.TMP"
$ b_begin = "$! BEGIN SSH X11 (SSH_X11_SETUP.COM)"
$ b_end   = "$! END SSH X11"
$ IF verb .EQS. "CHECK" THEN GOTO check
$ IF .NOT. F$PRIVILEGE("SYSPRV")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run this as a system manager with SYSPRV"
$   EXIT 2
$ ENDIF
$ IF verb .EQS. "TABLE" THEN GOTO table
$ IF verb .EQS. "INSTALL" THEN GOTO install
$ IF verb .EQS. "REMOVE" THEN GOTO remove
$ WRITE SYS$OUTPUT "%''me'-F-BADVERB, use INSTALL, TABLE, REMOVE or CHECK"
$ EXIT 2
$!
$table:
$ IF F$TRNLNM("SSH$X11","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN GOTO table_acl
$ CREATE/NAME_TABLE SSH$X11 /PARENT_TABLE=LNM$SYSTEM_DIRECTORY /PROTECTION=(S:RWCD,O:RWCD,G:R,W:R)
$table_acl:
$ SET SECURITY/CLASS=LOGICAL_NAME_TABLE /ACL=(IDENTIFIER='uic',ACCESS=READ+WRITE) SSH$X11
$ WRITE SYS$OUTPUT "%''me'-I-TABLE, name table SSH$X11 ready, writable by ''uic'"
$! SSH$FAIL: sshd's failed-login counters (SHOW LOGICAL/TABLE=SSH$FAIL *); only the system can read it (no group or world access)
$ IF F$TRNLNM("SSH$FAIL","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN GOTO table_acl2
$ CREATE/NAME_TABLE SSH$FAIL /PARENT_TABLE=LNM$SYSTEM_DIRECTORY /PROTECTION=(S:RWCD,O:RWCD,G,W)
$table_acl2:
$ SET SECURITY/CLASS=LOGICAL_NAME_TABLE /ACL=(IDENTIFIER='uic',ACCESS=READ+WRITE) SSH$FAIL
$ WRITE SYS$OUTPUT "%''me'-I-TABLE, name table SSH$FAIL ready, writable by ''uic'"
$ IF verb .EQS. "TABLE" THEN EXIT 1
$ GOTO install_block
$!
$install:
$ GOTO table
$install_block:
$ IF F$SEARCH(sylogin) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOSYLOGIN, ''sylogin' not found: add the block by hand (vms/doc/install.md)"
$   EXIT 2
$ ENDIF
$ OPEN/READ/ERROR=nofile s_in 'sylogin'
$ found = 0
$ CALL hasblock
$ IF has_block
$ THEN
$   WRITE SYS$OUTPUT "%''me'-I-PRESENT, the block is already in ''sylogin'"
$   CLOSE s_in
$   EXIT 1
$ ENDIF
$ CLOSE s_in
$ COPY/LOG 'sylogin' 'sylogin'_BEFORE_SSH_X11
$ OPEN/READ s_in 'sylogin'
$ OPEN/WRITE s_out 'stmp'
$ placed = 0
$rd: READ/END_OF_FILE=rdone s_in line
$ IF .NOT. placed .AND. F$LOCATE("C O M M A N D S    A B O V E", line) .LT. F$LENGTH(line)
$ THEN
$   CALL writeblock
$   placed = 1
$ ENDIF
$ WRITE s_out line
$ GOTO rd
$rdone:
$ CLOSE s_in
$ IF .NOT. placed
$ THEN
$   CLOSE s_out
$   DELETE/NOLOG 'stmp';*
$   WRITE SYS$OUTPUT "%''me'-F-NOMARK, the 'A D D  C O M M A N D S  A B O V E' banner is not in ''sylogin': add the block by hand (vms/doc/install.md)"
$   EXIT 2
$ ENDIF
$ CLOSE s_out
$ RENAME/LOG 'stmp' 'sylogin'
$ SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'sylogin'
$ WRITE SYS$OUTPUT "%''me'-I-DONE, block added to ''sylogin' (the old file is ''sylogin'_BEFORE_SSH_X11)"
$ EXIT 1
$nofile:
$ WRITE SYS$OUTPUT "%''me'-F-OPEN, cannot read ''sylogin'"
$ EXIT 2
$!
$remove:
$ IF F$SEARCH(sylogin) .NES. ""
$ THEN
$   OPEN/READ s_in 'sylogin'
$   CALL hasblock
$   CLOSE s_in
$   IF has_block
$   THEN
$     COPY/LOG 'sylogin' 'sylogin'_BEFORE_SSH_X11_REMOVE
$     OPEN/READ s_in 'sylogin'
$     OPEN/WRITE s_out 'stmp'
$     skip = 0
$rrd: READ/END_OF_FILE=rrdone s_in line
$     IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN skip = 1
$     IF .NOT. skip THEN WRITE s_out line
$     IF skip .AND. F$EXTRACT(0,F$LENGTH(b_end),line) .EQS. b_end THEN skip = 0
$     GOTO rrd
$rrdone:
$     CLOSE s_in
$     CLOSE s_out
$     RENAME/LOG 'stmp' 'sylogin'
$     SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'sylogin'
$   ENDIF
$ ENDIF
$ IF F$TRNLNM("SSH$X11","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN DEASSIGN/TABLE_NAME=LNM$SYSTEM_DIRECTORY SSH$X11
$ IF F$TRNLNM("SSH$FAIL","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. "" THEN DEASSIGN/TABLE_NAME=LNM$SYSTEM_DIRECTORY SSH$FAIL
$ WRITE SYS$OUTPUT "%''me'-I-REMOVED, block and table removed"
$ EXIT 1
$!
$check:
$ IF F$TRNLNM("SSH$X11","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH$X11 name table: present"
$   SHOW SECURITY/CLASS=LOGICAL_NAME_TABLE SSH$X11
$ ELSE
$   WRITE SYS$OUTPUT "SSH$X11 name table: MISSING (run  @SSH_X11_SETUP TABLE  at startup)"
$ ENDIF
$ IF F$TRNLNM("SSH$FAIL","LNM$SYSTEM_DIRECTORY",,,,"TABLE_NAME") .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "SSH$FAIL name table: present"
$ ELSE
$   WRITE SYS$OUTPUT "SSH$FAIL name table: MISSING (run  @SSH_X11_SETUP TABLE  at startup)"
$ ENDIF
$ IF F$SEARCH(sylogin) .NES.  ""
$ THEN
$   SEARCH/NOHIGHLIGHT 'sylogin' "SSH X11" /OUTPUT=SYS$OUTPUT
$   IF $SEVERITY .NE. 1 THEN WRITE SYS$OUTPUT "block in ''sylogin': MISSING"
$ ENDIF
$ EXIT 1
$!
$hasblock: SUBROUTINE
$ has_block == 0
$hb: READ/END_OF_FILE=hbd s_in hl
$ IF F$EXTRACT(0,F$LENGTH(b_begin),hl) .EQS. b_begin THEN has_block == 1
$ GOTO hb
$hbd: CLOSE s_in
$ OPEN/READ s_in 'sylogin'
$ EXIT
$ ENDSUBROUTINE
$!
$writeblock: SUBROUTINE
$ q = """"
$ a2 = "'" + "'"
$ WRITE s_out b_begin
$ WRITE s_out "$! sshd publishes ""[USER|]host:n.s"" for this terminal in the name table SSH$X11; define DECW$DISPLAY for the job (unless one exists)."
$ WRITE s_out "$! A value with ""USER|"" is used only by that user (a stale entry on a reused terminal name cannot give another user a display)."
$ WRITE s_out "$ IF F$MODE() .NES. ""INTERACTIVE"" THEN GOTO ssh_x11_done"
$ WRITE s_out "$ ssh_xtt = F$EDIT(F$GETDVI(""SYS$COMMAND"",""DEVNAM""),""UPCASE"")"
$ WRITE s_out "$ IF F$LOCATE(""$"",ssh_xtt) .LT. F$LENGTH(ssh_xtt) THEN ssh_xtt = F$ELEMENT(1,""$"",ssh_xtt)"
$ WRITE s_out "$ ssh_xtt = ssh_xtt - ""_"" - "":"""
$! SSH_CLIENT / SSH_CONNECTION as job logical names, from "USER|client-ip client-port server-ip server-port" published under <terminal>_C
$ WRITE s_out "$ ssh_xc1 = F$TRNLNM(ssh_xtt + ""_C"",""SSH$X11"")"
$ WRITE s_out "$ IF ssh_xc1 .NES. """" .AND. F$TRNLNM(""SSH_CLIENT"") .EQS. """""
$ WRITE s_out "$ THEN"
$ WRITE s_out "$   IF F$EDIT(F$ELEMENT(0,""|"",ssh_xc1),""UPCASE"") .EQS. F$EDIT(F$GETJPI("""",""USERNAME""),""TRIM,UPCASE"")"
$ WRITE s_out "$   THEN"
$ WRITE s_out "$     ssh_xc1 = F$ELEMENT(1,""|"",ssh_xc1)"
$ WRITE s_out "$     ssh_xa = F$ELEMENT(0,"" "",ssh_xc1)"
$ WRITE s_out "$     ssh_xb = F$ELEMENT(1,"" "",ssh_xc1)"
$ WRITE s_out "$     ssh_xd = F$ELEMENT(2,"" "",ssh_xc1)"
$ WRITE s_out "$     ssh_xe = F$ELEMENT(3,"" "",ssh_xc1)"
$ WRITE s_out "$     DEFINE/JOB SSH_CLIENT " + q + a2 + "ssh_xa' " + a2 + "ssh_xb' " + a2 + "ssh_xe'" + q
$ WRITE s_out "$     DEFINE/JOB SSH_CONNECTION " + q + a2 + "ssh_xa' " + a2 + "ssh_xb' " + a2 + "ssh_xd' " + a2 + "ssh_xe'" + q
$ WRITE s_out "$   ENDIF"
$ WRITE s_out "$ ENDIF"
$ WRITE s_out "$ IF F$TYPE(ssh_xc1) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xc1"
$ WRITE s_out "$ IF F$TYPE(ssh_xa) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xa"
$ WRITE s_out "$ IF F$TYPE(ssh_xb) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xb"
$ WRITE s_out "$ IF F$TYPE(ssh_xd) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xd"
$ WRITE s_out "$ IF F$TYPE(ssh_xe) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xe"
$ WRITE s_out "$ IF F$TRNLNM(""DECW$DISPLAY"") .NES. """" THEN GOTO ssh_x11_done"
$ WRITE s_out "$ ssh_xtt = F$EDIT(F$GETDVI(""SYS$COMMAND"",""DEVNAM""),""UPCASE"")"
$ WRITE s_out "$ IF F$LOCATE(""$"",ssh_xtt) .LT. F$LENGTH(ssh_xtt) THEN ssh_xtt = F$ELEMENT(1,""$"",ssh_xtt)"
$ WRITE s_out "$ ssh_xtt = ssh_xtt - ""_"" - "":"""
$ WRITE s_out "$ ssh_xdisp = F$TRNLNM(ssh_xtt,""SSH$X11"")"
$ WRITE s_out "$ IF ssh_xdisp .EQS. """" THEN GOTO ssh_x11_done"
$ WRITE s_out "$ IF F$LOCATE(""|"",ssh_xdisp) .LT. F$LENGTH(ssh_xdisp)"
$ WRITE s_out "$ THEN"
$ WRITE s_out "$   IF F$EDIT(F$ELEMENT(0,""|"",ssh_xdisp),""UPCASE"") .NES. F$EDIT(F$GETJPI("""",""USERNAME""),""TRIM,UPCASE"") THEN GOTO ssh_x11_done"
$ WRITE s_out "$   ssh_xdisp = F$ELEMENT(1,""|"",ssh_xdisp)"
$ WRITE s_out "$ ENDIF"
$ a1 = F$EXTRACT(0,1,a2)
$! The supported way to name a TCP/IP display is SET DISPLAY (it creates a WSAn: device and points DECW$DISPLAY at it), so SHOW DISPLAY and
$! the DECwindows utilities work; a bare "host:n.s" opens for Xlib clients but fails in SHOW DISPLAY (SYSTEM-F-IVDEVNAM). If SET DISPLAY fails,
$! fall back to the bare string; either way SYLOGIN carries on.
$ WRITE s_out "$ ssh_xr = F$ELEMENT(1,"":"",ssh_xdisp)"
$ WRITE s_out "$ ssh_xh = F$ELEMENT(0,"":"",ssh_xdisp)"
$ WRITE s_out "$ ssh_xs = F$ELEMENT(0,""."",ssh_xr)"
$ WRITE s_out "$ ssh_xc = F$ELEMENT(1,""."",ssh_xr)"
$ WRITE s_out "$ ON ERROR THEN CONTINUE"
$ WRITE s_out "$ SET DISPLAY/CREATE/TRANSPORT=TCPIP/NODE=" + a1 + "ssh_xh" + a1 + "/SERVER=" + a1 + "ssh_xs" + a1 + "/SCREEN=" + a1 + "ssh_xc" + a1
$ WRITE s_out "$ ON ERROR THEN EXIT"
$ WRITE s_out "$ IF F$TRNLNM(""DECW$DISPLAY"") .EQS. """" THEN DEFINE/JOB DECW$DISPLAY " + q + a2 + "ssh_xdisp'" + q
$ WRITE s_out "$ssh_x11_done:"
$ WRITE s_out "$ IF F$TYPE(ssh_xtt) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xtt"
$ WRITE s_out "$ IF F$TYPE(ssh_xdisp) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xdisp"
$ WRITE s_out "$ IF F$TYPE(ssh_xr) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xr"
$ WRITE s_out "$ IF F$TYPE(ssh_xh) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xh"
$ WRITE s_out "$ IF F$TYPE(ssh_xs) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xs"
$ WRITE s_out "$ IF F$TYPE(ssh_xc) .NES. """" THEN DELETE/SYMBOL/LOCAL ssh_xc"
$ WRITE s_out b_end
$ EXIT
$ ENDSUBROUTINE
