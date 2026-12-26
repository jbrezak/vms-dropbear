$! VAX test of SSHKEYGEN: RFC 8032 vector, generation, consistency, import.
$ SET NOON
$ here = F$ENVIRONMENT("DEFAULT")
$ SSHKEYGEN :== $'here'SSHKEYGEN.EXE
$ fail = 0
$ DELETE/NOCONFIRM/NOLOG KGT_*.*;*
$! The entropy file is a pool that each use ratchets in place: work on a copy.
$ COPY/NOLOG TEST_ENTROPY.HEX KGT_POOL.HEX
$ DEFINE/PROCESS SSH_RANDOM 'here'KGT_POOL.HEX
$!
$! 1. RFC 8032 test vector 1: seed -> public key line and fingerprint
$ DEFINE/USER SYS$OUTPUT KGT_Y.TMP
$ SSHKEYGEN -y -f TEST_RFC_SEED.HEX "-C" rfc
$ OPEN/READ F KGT_Y.TMP
$ READ F got
$ CLOSE F
$ OPEN/READ F TEST_RFC.PUB
$ READ F want
$ CLOSE F
$ IF got .NES. want THEN fail = 1
$ IF got .NES. want THEN WRITE SYS$OUTPUT "FAIL rfc public key: ", got
$ DEFINE/USER SYS$OUTPUT KGT_L.TMP
$ SSHKEYGEN -l -f TEST_RFC.PUB
$ OPEN/READ F KGT_L.TMP
$ READ F got
$ CLOSE F
$ IF F$LOCATE("SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8", got) .EQ. F$LENGTH(got) THEN fail = 1
$ IF F$LOCATE("SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8", got) .EQ. F$LENGTH(got) THEN WRITE SYS$OUTPUT "FAIL rfc fingerprint: ", got
$!
$! 2. Generate from the entropy file; the seed and public key must agree
$ DEFINE/USER SYS$OUTPUT KGT_G.TMP
$ SSHKEYGEN -f KGT_HOST.HEX "-C" "vax test"
$ IF .NOT. $STATUS THEN fail = 1
$ IF .NOT. $STATUS THEN WRITE SYS$OUTPUT "FAIL generate status"
$ IF F$SEARCH("KGT_HOST.HEX") .EQS. "" THEN fail = 1
$ IF F$SEARCH("KGT_HOST.PUB") .EQS. "" THEN fail = 1
$ OPEN/READ F KGT_HOST.HEX
$ READ F seed
$ CLOSE F
$ IF F$LENGTH(seed) .NE. 64 THEN fail = 1
$ IF F$LENGTH(seed) .NE. 64 THEN WRITE SYS$OUTPUT "FAIL seed length ", F$LENGTH(seed)
$ IF seed .EQS. "0000000000000000000000000000000000000000000000000000000000000000" THEN fail = 1
$ DEFINE/USER SYS$OUTPUT KGT_Y2.TMP
$ SSHKEYGEN -y -f KGT_HOST.HEX "-C" "vax test"
$ OPEN/READ F KGT_Y2.TMP
$ READ F got
$ CLOSE F
$ OPEN/READ F KGT_HOST.PUB
$ READ F want
$ CLOSE F
$ IF got .NES. want THEN fail = 1
$ IF got .NES. want THEN WRITE SYS$OUTPUT "FAIL seed/public key mismatch"
$! The pool must now hold the first ChaCha20 ratchet state (RFC 8439 reference),
$! in the same single file version.
$ OPEN/READ F KGT_POOL.HEX
$ READ F got
$ CLOSE F
$ IF got .NES. "73e7887c11effc3a9bc5adc8493f8fb87b6e7e3210699f4d86e13da4bcbbdb1203b78256cc1bd767e4cfed17" THEN fail = 1
$ IF got .NES. "73e7887c11effc3a9bc5adc8493f8fb87b6e7e3210699f4d86e13da4bcbbdb1203b78256cc1bd767e4cfed17" THEN WRITE SYS$OUTPUT "FAIL pool state 1: ", got
$ IF F$SEARCH("KGT_POOL.HEX;2") .NES. "" THEN fail = 1
$ IF F$SEARCH("KGT_POOL.HEX;2") .NES. "" THEN WRITE SYS$OUTPUT "FAIL pool gained a version"
$ pro = F$FILE_ATTRIBUTES("KGT_HOST.HEX","PRO")
$ WRITE SYS$OUTPUT "seed protection: ", pro
$ IF F$LOCATE("WORLD:R", pro) .NE. F$LENGTH(pro) THEN fail = 1
$ IF F$LOCATE("WORLD:E", pro) .NE. F$LENGTH(pro) THEN fail = 1
$ IF F$LOCATE("GROUP:R", pro) .NE. F$LENGTH(pro) THEN fail = 1
$!
$! 3. Refuse to overwrite an existing seed
$ DEFINE/USER SYS$OUTPUT KGT_G2.TMP
$ DEFINE/USER SYS$ERROR KGT_G2.ERR
$ SSHKEYGEN -f KGT_HOST.HEX
$ IF $STATUS THEN fail = 1
$ IF $STATUS THEN WRITE SYS$OUTPUT "FAIL overwrite was not refused"
$ IF F$SEARCH("KGT_HOST.HEX;2") .NES. "" THEN fail = 1
$ OPEN/READ F KGT_POOL.HEX
$ READ F got
$ CLOSE F
$ IF got .NES. "73e7887c11effc3a9bc5adc8493f8fb87b6e7e3210699f4d86e13da4bcbbdb1203b78256cc1bd767e4cfed17" THEN fail = 1
$ IF got .NES. "73e7887c11effc3a9bc5adc8493f8fb87b6e7e3210699f4d86e13da4bcbbdb1203b78256cc1bd767e4cfed17" THEN WRITE SYS$OUTPUT "FAIL refused run changed the pool: ", got
$! A second generation uses the next state and gives a different key
$ DEFINE/USER SYS$OUTPUT KGT_G3.TMP
$ SSHKEYGEN -f KGT_HOST2.HEX
$ IF .NOT. $STATUS THEN fail = 1
$ OPEN/READ F KGT_HOST2.HEX
$ READ F seed2
$ CLOSE F
$ IF seed2 .EQS. seed THEN fail = 1
$ IF seed2 .EQS. seed THEN WRITE SYS$OUTPUT "FAIL second key equals the first"
$ OPEN/READ F KGT_POOL.HEX
$ READ F got
$ CLOSE F
$ IF got .NES. "99b938f854356e051a8e0a8c2842370af745a47b30444d8f4fe2a13bb2b4819ebcb85b08738c3957cb2ec16e" THEN fail = 1
$ IF got .NES. "99b938f854356e051a8e0a8c2842370af745a47b30444d8f4fe2a13bb2b4819ebcb85b08738c3957cb2ec16e" THEN WRITE SYS$OUTPUT "FAIL pool state 2: ", got
$!
$! 4. Import an OpenSSH public key as 64 hex digits
$ DEFINE/USER SYS$OUTPUT KGT_I.TMP
$ SSHKEYGEN -i TEST_RFC.PUB -f KGT_USER.HEX
$ IF .NOT. $STATUS THEN fail = 1
$ OPEN/READ F KGT_USER.HEX
$ READ F got
$ CLOSE F
$ IF got .NES. "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" THEN fail = 1
$ IF got .NES. "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" THEN WRITE SYS$OUTPUT "FAIL import: ", got
$!
$! 5. Without an entropy source generation must fail (no clock fallback)
$ DEASSIGN/PROCESS SSH_RANDOM
$ DEFINE/PROCESS SSH_RANDOM 'here'KGT_MISSING.HEX
$ DEFINE/USER SYS$OUTPUT KGT_N.TMP
$ DEFINE/USER SYS$ERROR KGT_N.ERR
$ SSHKEYGEN -f KGT_NOENT.HEX
$ IF $STATUS THEN fail = 1
$ IF $STATUS THEN WRITE SYS$OUTPUT "FAIL generation without entropy succeeded"
$ IF F$SEARCH("KGT_NOENT.HEX") .NES. "" THEN fail = 1
$ DEASSIGN/PROCESS SSH_RANDOM
$!
$ DELETE/NOCONFIRM/NOLOG KGT_*.*;*
$ IF fail THEN WRITE SYS$OUTPUT "SSHKEYGEN VAX FAIL"
$ IF .NOT. fail THEN WRITE SYS$OUTPUT "SSHKEYGEN VAX PASS"
$ EXIT 1
