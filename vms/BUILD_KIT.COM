$! BUILD_KIT.COM - make the PCSI kit (DROPBEAR-VAXVMS-SSH-...PCSI) from a built tree.
$!
$! Run it from the build root, the directory that holds [.SRC] and [.VMS] after MMS has built everything:
$!
$!     $ SET DEFAULT DISK:[DROPBEAR]
$!     $ @[.VMS]BUILD_KIT.COM
$!
$! It gathers the four images, the procedures, CLD and help files and the kit inputs in [.KIT.MAT], then runs PRODUCT PACKAGE on
$! the product description file [.VMS.KIT]DROPBEAR_PDF.TXT. The kit is written to [.KIT]. The product version comes from that file.
$! PRODUCT PACKAGE shows the product and asks "Do you want to continue? [YES]": press Return. For a batch job, put a line with YES after
$! the command that runs this procedure.
$! Needs the PCSI utility of OpenVMS VAX V7.3 and write access to the build root.
$!
$ SET NOON
$ me = "BUILD_KIT"
$ root = F$ENVIRONMENT("DEFAULT")
$ missing = 0
$ images = "[.SRC]DROPBEAR_SSHD.EXE,[.SRC]SSH.EXE,[.VMS.SSHD]SSHKEYGEN.EXE,[.VMS]SSH_SCP.EXE"
$ procs  = "[.VMS]SSHD_RUN.COM,[.VMS]SSH_X11_SETUP.COM,[.VMS]SSH.CLD,[.VMS]SSH.HLP,[.VMS]SSHKEYGEN.CLD,[.VMS]SSHKEYGEN.HLP"
$ kitin  = "[.VMS.KIT]DROPBEAR_INSTALL.TXT,[.VMS.KIT]LICENSE.TXT,[.VMS.KIT]DROPBEAR$INSTALL.COM,[.VMS.KIT]DROPBEAR$REMOVE.COM"
$ pdf    = "[.VMS.KIT]DROPBEAR_PDF.TXT"
$ all = images + "," + procs + "," + kitin + "," + pdf
$ i = 0
$check:
$   f = F$ELEMENT(i, ",", all)
$   IF f .EQS. "," THEN GOTO checked
$   IF F$SEARCH(f) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-E-NOFILE, ''f' not found under ''root' (build the tree with MMS first, see doc/developing.md)"
$     missing = missing + 1
$   ENDIF
$   i = i + 1
$   GOTO check
$checked:
$ IF missing .GT. 0 THEN EXIT 2
$ CREATE/DIRECTORY [.KIT.MAT]
$ DELETE/NOLOG [.KIT.MAT]*.*;*     ! stale versions would make the material ambiguous
$ i = 0
$copy:
$   f = F$ELEMENT(i, ",", all)
$   IF f .EQS. "," THEN GOTO copied
$   COPY 'f' [.KIT.MAT]
$   i = i + 1
$   GOTO copy
$copied:
$ COPY 'pdf' [.KIT]
$ ! the images run in every user's session, and PCSI carries the material's protection to the installed files
$ SET PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) [.KIT.MAT]*.*;*
$ PRODUCT PACKAGE SSH /SOURCE=[.KIT]DROPBEAR_PDF.TXT /DESTINATION=[.KIT] /MATERIAL=[.KIT.MAT] /FORMAT=SEQUENTIAL
$ IF F$SEARCH("[.KIT]DROPBEAR-VAXVMS-SSH-*.PCSI") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-E-NOKIT, PRODUCT PACKAGE did not write a kit"
$   EXIT 2
$ ENDIF
$ DIRECTORY/SIZE=ALL/DATE [.KIT]DROPBEAR-VAXVMS-SSH-*.PCSI
$ WRITE SYS$OUTPUT "%''me'-I-DONE, kit written to ''F$ENVIRONMENT("DEFAULT")'KIT]"
$ EXIT 1
