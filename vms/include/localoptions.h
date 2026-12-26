/* VMS spike configuration: only the algorithms the hybrid sshd supports
 * chacha20-poly1305 cipher, curve25519 and mlkem768x25519
 * key exchange, ssh-ed25519 host and user keys, hmac-sha2-256 (unused by
 * the AEAD cipher but required by the algorithm tables), no compression. */
#ifndef VMS_LOCALOPTIONS_H
#define VMS_LOCALOPTIONS_H

#define INETD_MODE 1
#define DROPBEAR_REEXEC 0
#define DROPBEAR_SMALL_CODE 1
#define DO_MOTD 0
#define DO_HOST_LOOKUP 0

/* Unneeded features. */
#define DROPBEAR_X11FWD 0
#define VMS_X11FWD 1   /* our own X11 forwarding (vms/vms_x11.c, doc/x11.md); uses the listener layer */
#define DROPBEAR_CLI_LOCALTCPFWD 0
#define DROPBEAR_CLI_REMOTETCPFWD 0
#define DROPBEAR_SVR_LOCALTCPFWD 0
#define DROPBEAR_SVR_REMOTETCPFWD 0
#define DROPBEAR_SVR_LOCALSTREAMFWD 0
#define DROPBEAR_SVR_REMOTESTREAMFWD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_CLI_AGENTFWD 0
#define DROPBEAR_CLI_PROXYCMD 0
#define DROPBEAR_CLI_NETCAT 0
#define DROPBEAR_SFTPSERVER 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_SVR_MULTIUSER 0
#define DROPBEAR_SVR_PUBKEY_OPTIONS 0
/* Client (dbclient) features, used when DROPBEAR_CLIENT is compiled in: password and public-key authentication only. */
#define DROPBEAR_CLI_PASSWORD_AUTH 1
#define DROPBEAR_CLI_PUBKEY_AUTH 1
#ifdef __VMS
#define DROPBEAR_DEFAULT_CLI_AUTHKEY "SYS$LOGIN:[.SSH]ID_ED25519"
#define DROPBEAR_USE_SSH_CONFIG 1
#define DROPBEAR_KEX_FIRST_FOLLOWS 0
#endif
#define DROPBEAR_CLI_ASKPASS_HELPER 0
#define DROPBEAR_CLI_COMPRESSION 0

/* Ciphers and MACs: ChaCha20-Poly1305 only; hmac-sha2-256 for the tables. */
#define DROPBEAR_AES128 0
#define DROPBEAR_AES256 0
#define DROPBEAR_3DES 0
#define DROPBEAR_CHACHA20POLY1305 1
#define DROPBEAR_ENABLE_CTR_MODE 0
#define DROPBEAR_ENABLE_CBC_MODE 0
#define DROPBEAR_ENABLE_GCM_MODE 0
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SHA2_256_HMAC 1
#define DROPBEAR_SHA2_512_HMAC 0
#define DROPBEAR_SHA1_96_HMAC 0

/* Host and user keys: Ed25519 only. */
#define DROPBEAR_RSA 0
#define DROPBEAR_RSA_SHA1 0
#define DROPBEAR_DSS 0
#define DROPBEAR_ECDSA 0
#define DROPBEAR_ED25519 1
#define DROPBEAR_SK_KEYS 0

/* Key exchange: curve25519, the ML-KEM hybrid and the sntrup761 hybrid. */
#define DROPBEAR_DH_GROUP1 0
#define DROPBEAR_DH_GROUP1_CLIENTONLY 0
#define DROPBEAR_DH_GROUP14_SHA1 0
#define DROPBEAR_DH_GROUP14_SHA256 0
#define DROPBEAR_DH_GROUP16 0
#define DROPBEAR_ECDH 0
#define DROPBEAR_CURVE25519 1
#define DROPBEAR_SNTRUP761 1   /* sntrup761x25519-sha512[@openssh.com]: library sntrup761 + SHA-512 shim */
#define DROPBEAR_MLKEM768 1

/* Rekey thresholds (server-initiated key exchange): variables with upstream's defaults (1 GB of
 * data, 8 hours), so a test listener can lower them with the process logicals SSHD_REKEY_BYTES and
 * SSHD_REKEY_SECONDS (vms_io.c, vms_rekey_init). Nothing sets them in the installed service. */
extern unsigned int vms_rekey_data;
extern long vms_rekey_timeout;
#define KEX_REKEY_DATA vms_rekey_data
#define KEX_REKEY_TIMEOUT vms_rekey_timeout

/* Authentication: password auth needs a SYSUAF design, left off in the spike. */
#define DROPBEAR_SVR_PASSWORD_AUTH 1   /* VMS: SYSUAF check in vms/vms_auth.c, not crypt() */
#define DROPBEAR_SVR_PUBKEY_AUTH 1

#ifndef DISABLE_ZLIB
#define DISABLE_ZLIB 1
#endif

#endif
