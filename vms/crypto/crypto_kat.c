/* Known-answer tests for the 32-bit curve and SHA-512 implementation.
 * X25519: RFC 7748 section 5.2.
 * Ed25519: RFC 8032 section 7.1, first test vector.
 * SHA-512: FIPS 180-4, "abc".
 */
#include <stdio.h>
#include <string.h>
#include "compact25519/c25519/c25519.h"
#include "compact25519/compact_x25519.h"
#include "compact25519/c25519/sha512.h"
#include "compact25519/compact_ed25519.h"
#include "poly1305_donna/poly1305-donna.h"
#include "crypto32.h"
#include "mlkem768/fips202.h"
#include "mlkem768/kem.h"
#include "mlkem768/vms_random.h"
#include "sntrup761.h"

static int hexbytes(unsigned char *out, const char *hex, unsigned int n)
{
    unsigned int i;
    for (i = 0; i < n; i++) {
        unsigned int a, b;
        if (sscanf(hex + 2 * i, "%1x%1x", &a, &b) != 2) return 0;
        out[i] = (unsigned char)((a << 4) | b);
    }
    return 1;
}

static int eqhex(const unsigned char *got, const char *hex, unsigned int n)
{
    unsigned char expected[128];
    return n <= sizeof(expected) && hexbytes(expected, hex, n) &&
           memcmp(got, expected, n) == 0;
}

static int test_x25519(void)
{
    static const char *scalars[2] = {
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"
    };
    static const char *points[2] = {
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"
    };
    static const char *answers[2] = {
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    };
    unsigned char scalar[32], point[32], got[32];
    int i;
    for (i = 0; i < 2; i++) {
        if (!hexbytes(scalar, scalars[i], 32) ||
            !hexbytes(point, points[i], 32)) return 0;
        c25519_prepare(scalar);
        c25519_smult(got, point, scalar);
        if (!eqhex(got, answers[i], 32)) {
            unsigned int j;
            printf("X25519 vector %d got ", i + 1);
            for (j = 0; j < 32; j++) printf("%02x", got[j]);
            puts("");
            return 0;
        }
    }
    {
        unsigned char low_order[32] = {0};
        if (compact_x25519_shared_checked(got, scalar, low_order) != -1) return 0;
        if (compact_x25519_shared_checked(got, scalar, point) != 0) return 0;
    }
    return 1;
}

static int test_sha512(void)
{
    struct sha512_state state;
    unsigned char digest[64];
    sha512_init(&state);
    sha512_final(&state, (const unsigned char *)"abc", 3);
    sha512_get(&state, digest, 0, sizeof(digest));
    return eqhex(digest,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64);
}

static int test_ed25519(void)
{
    unsigned char seed[32], secret[64], pub[32], sig[64];
    static const unsigned char order[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
        0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
    };
    unsigned char malleable[64], forged[64], identity[32] = {1};
    unsigned int i, carry;
    if (!hexbytes(seed,
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", 32)) return 0;
    compact_ed25519_keygen(secret, pub, seed);
    if (!eqhex(pub,
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", 32)) return 0;
    compact_ed25519_sign(sig, secret, "", 0);
    if (!eqhex(sig,
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", 64)) return 0;
    if (!compact_ed25519_verify(sig, pub, "", 0)) return 0;
    memcpy(malleable, sig, sizeof(sig));
    carry = 0;
    for (i = 0; i < 32; i++) {
        carry += (unsigned int)malleable[32 + i] + order[i];
        malleable[32 + i] = (unsigned char)carry;
        carry >>= 8;
    }
    if (compact_ed25519_verify(malleable, pub, "", 0)) return 0;
    if (!hexbytes(forged,
        "5866666666666666666666666666666666666666666666666666666666666666", 32)) return 0;
    memset(forged + 32, 0, 32);
    forged[32] = 1;
    if (compact_ed25519_verify(forged, identity, "", 0)) return 0;
    /* y = p + 1 decodes to the identity unless canonical encoding is checked. */
    if (!hexbytes(identity,
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 32)) return 0;
    if (compact_ed25519_verify(forged, identity, "", 0)) return 0;
    return 1;
}

static int test_poly1305(void)
{
    unsigned char key[32], tag[16];
    const char *msg = "Cryptographic Forum Research Group";
    if (!hexbytes(key,
        "85d6be7857556d337f4452fe42d506a8"
        "0103808afb0db2fd4abff6af4149f51b", 32)) return 0;
    poly1305_auth(tag, (const unsigned char *)msg, strlen(msg), key);
    return eqhex(tag, "a8061dc1305136c6c22b8baf0c0127a9", 16) &&
           poly1305_power_on_self_test();
}

static int test_aead(void)
{
    unsigned char key[32], nonce[12], aad[12], ciphertext[128], plaintext[128], tag[16];
    const char *message = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t n = strlen(message);
    unsigned int i;
    if (!hexbytes(key, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", 32) ||
        !hexbytes(nonce, "070000004041424344454647", 12) ||
        !hexbytes(aad, "50515253c0c1c2c3c4c5c6c7", 12)) return 0;
    if (vms_chacha20poly1305_encrypt(key, nonce, aad, 12,
            (const unsigned char *)message, n, ciphertext, tag) != 0) return 0;
    if (!eqhex(ciphertext,
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
, 114)) return 0;
    if (!eqhex(tag, "1ae10b594f09e26a7e902ecbd0600691", 16)) return 0;
    if (vms_chacha20poly1305_decrypt(key, nonce, aad, 12,
            ciphertext, n, tag, plaintext) != 0 ||
        memcmp(plaintext, message, n) != 0) return 0;
    for (i = 0; i < 16; i++) {
        tag[i] ^= 1;
        memset(plaintext, 0x5a, n);
        if (vms_chacha20poly1305_decrypt(key, nonce, aad, 12,
                ciphertext, n, tag, plaintext) == 0 || plaintext[0] != 0x5a) return 0;
        tag[i] ^= 1;
    }
    return 1;
}

static int test_ssh_chachapoly(void)
{
    /* OpenSSH cipher-chachapoly.c construction; expected bytes generated
     * with independent primitives.
     */
    unsigned char key[64], input[81], output[81], decoded[81], tag[16], header[4];
    unsigned int i;
    for (i = 0; i < 64; i++) key[i] = (unsigned char)i;
    if (!hexbytes(input,
        "0000004d535348207061636b65742074657374207061796c6f61642c206163726f"
        "737320612043686143686120626c6f636b20626f756e646172793a200001020304"
        "05060708090a0b0c0d0e0f10111213", 81)) return 0;
    if (vms_ssh_chachapoly_encrypt(key, 0x01020304UL, input, 77,
            output, tag) != 0) return 0;
    if (!eqhex(output,
        "bc798036c5915492ab7045c2b1190488cd332e54714c6dbb5cd809f2ad132f"
        "d84e295cf801fd632944339120e26047f41883fe6de13ad561aa3f7751c8423e"
        "06c1bc4e2b5df79c3d97b5c8f4e0cf236e6b", 81)) return 0;
    if (!eqhex(tag, "5072cb62060fec4483d7fd06087a28eb", 16)) return 0;
    vms_ssh_chachapoly_get_length(key, 0x01020304UL, output, header);
    if (memcmp(header, input, 4) != 0) return 0;
    if (vms_ssh_chachapoly_decrypt(key, 0x01020304UL, output, 77,
            tag, decoded) != 0 || memcmp(decoded, input, 81) != 0) return 0;
    for (i = 0; i < 16; i++) {
        tag[i] ^= 1;
        memset(decoded, 0x5a, sizeof(decoded));
        if (vms_ssh_chachapoly_decrypt(key, 0x01020304UL, output, 77,
                tag, decoded) == 0 || decoded[0] != 0x5a) return 0;
        tag[i] ^= 1;
    }
    return 1;
}

static int test_sha3(void)
{
    unsigned char digest[64];
    shake128ctx s;
    sha3_256(digest, (const unsigned char *)"", 0);
    if (!eqhex(digest,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", 32)) return 0;
    sha3_512(digest, (const unsigned char *)"", 0);
    if (!eqhex(digest,
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", 64)) return 0;
    shake128_absorb(&s, (const unsigned char *)"", 0);
    {
        unsigned char block[SHAKE128_RATE];
        shake128_squeezeblocks(block, 1, &s);
        if (!eqhex(block,
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", 32)) return 0;
    }
    shake128_ctx_release(&s);
    shake256(digest, 64, (const unsigned char *)"", 0);
    return eqhex(digest,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be", 64);
}

static int hash_eq(const unsigned char *data, size_t len, const char *expected)
{
    struct sha512_state s;
    unsigned char digest[64];
    size_t i;
    sha512_init(&s);
    for (i = 0; i + SHA512_BLOCK_SIZE <= len; i += SHA512_BLOCK_SIZE)
        sha512_block(&s, data + i);
    sha512_final(&s, data + i, len);
    sha512_get(&s, digest, 0, sizeof(digest));
    return eqhex(digest, expected, sizeof(digest));
}

static int test_mlkem768(void)
{
    /* Seed bytes 0..63 for KeyGen, 64..95 for Encaps. Expected digests were
     * computed by Python hashlib from matching PQClean and Dropbear/libcrux
     * outputs; all four full outputs compared byte-for-byte on the host.
     */
    static unsigned char pk[1184], sk[2400], ct[1088], ss[32], dec[32];
    unsigned char coins[96];
    unsigned int i;
    for (i = 0; i < sizeof(coins); i++) coins[i] = (unsigned char)i;
    if (k768_crypto_kem_keypair_derand(pk, sk, coins) != 0 ||
        k768_crypto_kem_enc_derand(ct, ss, pk, coins + 64) != 0 ||
        k768_crypto_kem_dec(dec, ct, sk) != 0) return 0;
    if (memcmp(ss, dec, sizeof(ss)) != 0) return 0;
    if (!hash_eq(pk, sizeof(pk),
        "a3aaf3255e57b184a9488d7f5020523f4ff489605aa69f3e66757e6984b9b44"
        "f087403898c0ec058ed5400d374b7d43f974396a8d0dc3db05fbf6281f3fa91a2")) return 0;
    if (!hash_eq(sk, sizeof(sk),
        "d884e7b8dd976c216ca1511ee983af776114c06ccf70fc624e18aed5eea73a9c"
        "5f44feaf997101d56fee3e3391ba0150971b89cf2c95b6ecaac708d27a770417")) return 0;
    if (!hash_eq(ct, sizeof(ct),
        "1c4084ad107279150b339211d9813c2e5f697c745992551527ee67aa16df1ad9"
        "4ed2717baa892f0c33cdafefc1b7c7e671c0b29ea560aa565e30f66c2cc0cd59")) return 0;
    return hash_eq(ss, sizeof(ss),
        "cdd00a602d8f820143c1da751510f3b537215567fbcf422c16dc22b1af3ef2bc"
        "8be44902f2e07a0c654eb0958af7bce39cc3632d57b5c6878501bde16717639c");
}

static unsigned int rng_counter;
static int kat_random(unsigned char *out, size_t len, void *context)
{
    size_t i;
    (void)context;
    for (i = 0; i < len; i++) out[i] = (unsigned char)(rng_counter++);
    return 0;
}

static int test_sntrup761(void)
{
    /* Deterministic byte stream 0,1,... . The original Dropbear/OpenSSH
     * compact implementation produced byte-identical outputs on the host.
     */
    static unsigned char pk[1158], sk[1763], ct[1039], ss[32], dec[32];
    rng_counter = 0;
    vms_crypto_set_random(kat_random, 0);
    if (crypto_kem_sntrup761_keypair(pk, sk) != 0 ||
        crypto_kem_sntrup761_enc(ct, ss, pk) != 0 ||
        crypto_kem_sntrup761_dec(dec, ct, sk) != 0) return 0;
    if (memcmp(ss, dec, sizeof(ss)) != 0) return 0;
    if (!hash_eq(pk, sizeof(pk),
        "d143b8a6705547a440b15918514fa8ff6f1771e8c2108903af0b58e99043c618"
        "3da58d74bcd936b5aef883bd5fe52637a7dd4d6c21d50979404c3e7db72ad3dc")) return 0;
    if (!hash_eq(sk, sizeof(sk),
        "efcc05f1db546e2aac4e36c7c668320f9f3e62f016519309af6404fbd6a11c397"
        "a241412bb37daf09b67cd27ce6e49e25f9ae6d137fc464123e97cac5c05bf87")) return 0;
    if (!hash_eq(ct, sizeof(ct),
        "36f0c98faffd6c5f93356bce18b0772d7b342beb546888d53db9e47722e517f6"
        "e4ea78e5d383e44d7b7e4549bd737aade4bcc0749e3a3dd2fef5075bd005ecd8")) return 0;
    return hash_eq(ss, sizeof(ss),
        "f4151ef5daa52bfca2a22972ff9d49e49d7e125560ef3c2ea2e3c2473cbec8a6"
        "f0aacc7d5ace1a52666bb70c94f53c6ef0b3b0a1ee9e1b4556efa00b6eb03a61");
}

int main(void)
{
    if (!test_sha512()) { puts("SHA512 KAT FAIL"); return 1; }
    if (!test_x25519()) { puts("X25519 KAT FAIL"); return 1; }
    if (!test_ed25519()) { puts("ED25519 KAT FAIL"); return 1; }
    if (!test_poly1305()) { puts("POLY1305 KAT FAIL"); return 1; }
    if (!test_aead()) { puts("CHACHA20POLY1305 KAT FAIL"); return 1; }
    if (!test_ssh_chachapoly()) { puts("SSH CHACHAPOLY KAT FAIL"); return 1; }
    if (!test_sha3()) { puts("SHA3 KAT FAIL"); return 1; }
    if (!test_mlkem768()) { puts("MLKEM768 KAT FAIL"); return 1; }
    if (!test_sntrup761()) { puts("SNTRUP761 KAT FAIL"); return 1; }
    puts("CRYPTO KAT PASS");
    return 0;
}
