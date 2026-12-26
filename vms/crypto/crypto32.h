#ifndef VMS_CRYPTO32_H_
#define VMS_CRYPTO32_H_

#include <stddef.h>

/* RFC 8439 ChaCha20 block; also used by the SSH RNG conditioner. */
void vms_chacha20_block(unsigned char out[64], const unsigned char key[32],
                        const unsigned char nonce[12], unsigned long counter);

/* RFC 8439 AEAD. Returns 0 on success, -1 on invalid length or tag.
 * Decrypt leaves plaintext untouched when authentication fails.
 */
int vms_chacha20poly1305_encrypt(const unsigned char key[32],
    const unsigned char nonce[12], const unsigned char *aad, size_t aad_len,
    const unsigned char *plaintext, size_t plaintext_len,
    unsigned char *ciphertext, unsigned char tag[16]);

int vms_chacha20poly1305_decrypt(const unsigned char key[32],
    const unsigned char nonce[12], const unsigned char *aad, size_t aad_len,
    const unsigned char *ciphertext, size_t ciphertext_len,
    const unsigned char tag[16], unsigned char *plaintext);

/* OpenSSH chacha20-poly1305@openssh.com packet construction. `input` and
 * `output` hold the four-byte packet length followed by payload_len bytes.
 * The 16-byte tag is separate. On tag failure decrypt does not write output.
 */
int vms_ssh_chachapoly_encrypt(const unsigned char key[64],
    unsigned long sequence, const unsigned char *input, size_t payload_len,
    unsigned char *output, unsigned char tag[16]);
int vms_ssh_chachapoly_decrypt(const unsigned char key[64],
    unsigned long sequence, const unsigned char *input, size_t payload_len,
    const unsigned char tag[16], unsigned char *output);
void vms_ssh_chachapoly_get_length(const unsigned char key[64],
    unsigned long sequence, const unsigned char encrypted_length[4],
    unsigned char length[4]);

#endif
