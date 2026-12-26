/* Isolate SSH ChaCha20-Poly1305 packet cost from sockets and PTD I/O. */
#include "crypto32.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

#define MAX_PAYLOAD 2048

static unsigned char key[64], plain[4 + MAX_PAYLOAD];
static unsigned char cipher[4 + MAX_PAYLOAD], recovered[4 + MAX_PAYLOAD];
static unsigned char tag[16];
static volatile unsigned int keep_result;

static int measure(size_t payload_len, int decrypt)
{
    clock_t start, elapsed;
    unsigned long loops = 0;
    double seconds, packets_per_second, bytes_per_second;
    if (vms_ssh_chachapoly_encrypt(key, 0, plain, payload_len,
                                   cipher, tag)) return -1;
    start = clock();
    if (start == (clock_t)-1) return -1;
    do {
        int rc;
        if (decrypt) {
            rc = vms_ssh_chachapoly_decrypt(key, 0, cipher, payload_len,
                                            tag, recovered);
            keep_result ^= recovered[4];
        } else {
            rc = vms_ssh_chachapoly_encrypt(key, loops, plain, payload_len,
                                            cipher, tag);
            keep_result ^= tag[0];
        }
        if (rc) return -1;
        loops++;
        elapsed = clock() - start;
        if (elapsed == (clock_t)-1) return -1;
    } while (elapsed < (clock_t)(CLOCKS_PER_SEC * 2) && loops < 100000UL);
    seconds = (double)elapsed / (double)CLOCKS_PER_SEC;
    if (seconds <= 0.0) return -1;
    packets_per_second = (double)loops / seconds;
    bytes_per_second = packets_per_second * (double)(payload_len + 4);
    printf("SSH CRYPTO %4lu %s: %.1f packets/s, %.1f bytes/s\n",
           (unsigned long)payload_len, decrypt ? "decrypt" : "encrypt",
           packets_per_second, bytes_per_second);
    if (decrypt && memcmp(recovered, plain, payload_len + 4)) return -1;
    return 0;
}

int main(void)
{
    size_t i;
    const size_t sizes[] = {32, 256, 1024, 2048};
    for (i = 0; i < sizeof(key); i++) key[i] = (unsigned char)i;
    for (i = 0; i < sizeof(plain); i++) plain[i] = (unsigned char)(i * 7);
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        if (measure(sizes[i], 0) || measure(sizes[i], 1)) return 1;
    }
    printf("CRYPTO PERF PASS %u\n", keep_result);
    return 0;
}
