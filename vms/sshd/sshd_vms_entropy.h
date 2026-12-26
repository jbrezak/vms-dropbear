#ifndef SSHD_VMS_ENTROPY_H
#define SSHD_VMS_ENTROPY_H

/* Mix changing VMS process and clock state into a trusted 44-byte seed.
 * The caller must already have obtained the seed from an entropy provider.
 */
void sshd_vms_mix_entropy(unsigned char seed[44]);


/* Hash the system-wide counters ($GETRMI, adapted from OpenSSL's rand_vms.c), this process, the system disk and the page file
 * into the seed. Mixed in, not credited as entropy; about 0.1 s. No-op off VMS. See the comment in sshd_vms_entropy.c. */
void sshd_vms_mix_system_state(unsigned char seed[44]);
/* How many collections asked $GETRMI for the whole list in one call successfully, and how many had to fall back to one item at a time. */
void sshd_vms_state_stats(unsigned int *batch_ok, unsigned int *batch_failed);

/* BOOTSTRAP ONLY. Gather 44 bytes from VMS state alone (the process table, the clock and
 * timing jitter between scans, chained through the same SHA-256 mix). There is no random
 * device on VMS, so this is weaker than 44 bytes typed from a good external source: an
 * attacker who knows roughly when it ran and the load on the system has far fewer than
 * 352 bits to guess. It exists so a lab or first install does not need console-typed
 * entropy; sshkeygen -n says so each time it is used. Returns 0, or -1 where the VMS
 * services are not available (non-VMS builds).
 */
int sshd_vms_bootstrap_entropy(unsigned char out[44]);

/* What kind of terminal a channel is: fills name with its device name (for example "_TNA824:") and returns 1 for a local
 * terminal (the console OPA0:, a TTA/TXA line), 0 for a network one (telnet TNA/NTY/RTA/TWA, LAT LTA, a pseudo-terminal FTA such as an
 * SSH session), -1 if it cannot be told. On an emulated VAX every session is a network one. */
int sshd_vms_terminal_kind(unsigned short chan, char *name, unsigned int name_size);

/* Typed-key seeding (VMS only): read keys from the terminal without echo until sshd_keytime has credited
 * want_bits bits of timing (sshd_keytime.h: irregular typing earns about 1 to 3 bits a key; a held key, a script or
 * a metronome earns nothing), mix every key, its clock tick and sub-tick phase, then the process scan, and return
 * 44 bytes. Prints its progress on SYS$OUTPUT. Returns 0, -1 if there is no terminal. Over telnet the timings are on
 * the network (the prompt says so for a network terminal). */
int sshd_vms_typed_entropy(unsigned char out[44], unsigned int want_bits);

#endif
