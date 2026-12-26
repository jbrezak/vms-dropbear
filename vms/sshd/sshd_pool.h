#ifndef SSHD_POOL_H
#define SSHD_POOL_H
/* Persistent entropy pool file: 88 hex digits (44 bytes) of state.
 *
 * sshd_pool_draw() reads the state S, derives
 *     output = ChaCha20(key=S[0..31], nonce=S[32..43], counter 0)[0..43]
 *     S'     = ChaCha20(key=S[0..31], nonce=S[32..43], counter 1)[0..43]
 * rewrites the file in place with S' (same length, one version) and only then
 * returns the output. A state is therefore never used twice, a crash loses at
 * most an unused output, and reading the file later does not reveal outputs
 * already handed out (ChaCha20 is one way). The file's security is the secrecy of
 * the initial seed: the ratchet adds no entropy of its own.
 *
 * The file is opened exclusively, so concurrent connections each get their own
 * state. Returns 0 on success, -1 on a missing, malformed or unwritable file or
 * a lock that is not released in about 10 seconds; the output is untouched then.
 */
int sshd_pool_draw(const char *path, unsigned char out[44]);
#endif
