$! SSHD_RUN.COM - TCP/IP Services auxiliary-server procedure for the Dropbear-engine sshd.
$! Runs once per connection as the service account TCPIP$SSH (SET SERVICE /USER_NAME=); installed
$! by SSHD_INSTALL.COM . Everything it uses is found
$! in the directory this procedure runs from: SSHD.EXE and HOST_SEED.HEX (read only), the [.VAR]
$! subdirectory with ENTROPY_POOL.HEX (rewritten on every use, so the service account owns it)
$! and the [.LOG] subdirectory. The SSH layer accepts "none"; LOGINOUT then asks for the VMS
$! username and password on the terminal, inside the encrypted channel.
$ SET NOON
$ proc = F$ENVIRONMENT("PROCEDURE")
$ home = F$PARSE(proc,,,"DEVICE") + F$PARSE(proc,,,"DIRECTORY")
$ base = F$EXTRACT(0, F$LENGTH(home) - 1, home)
$ pid = F$GETJPI("", "PID")
$! The TEST installation has its own copy of the scp helper, so that a new one can be tried without touching port 22.
$ IF F$LOCATE("SSHD_TEST", home) .LT. F$LENGTH(home) THEN DEFINE/PROCESS SSHD_SCP_IMAGE SYS$SYSTEM:SSH_SCP_TEST.EXE
$ DEFINE/PROCESS SSHD_AUX_SERVICE 1
$ DEFINE/PROCESS SSHD_HOST_SEED 'home'HOST_SEED.HEX
$ DEFINE/PROCESS SSHD_ENTROPY_SOURCE 'base'.VAR]ENTROPY_POOL.HEX
$! One log pair per connection (the pool file is locked per draw, so connections can overlap).
$ DEFINE/PROCESS SYS$OUTPUT 'base'.LOG]SSHD_'pid'.LOG
$ DEFINE/PROCESS SYS$ERROR 'base'.LOG]SSHD_'pid'.ERR
$ RUN 'home'SSHD.EXE
$ EXIT $STATUS
