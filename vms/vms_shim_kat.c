/* Known-answer test for the Dropbear VMS shims (vms_tomcrypt.c, vms_tommath.c,
 * vms_algos.c). Builds on the host and on the VAX; prints DROPBEAR SHIM KAT PASS. */
#include <stdio.h>
#include <string.h>
#include "../vms/include/tomcrypt.h"
#include "../vms/include/tommath.h"

/* adapters (vms_algos.c) and libtomcrypt entry points */
void dropbear_curve25519_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p);
void dropbear_ed25519_sign(const unsigned char *m, unsigned long mlen, unsigned char *s, unsigned long *slen,
                           const unsigned char *sk, const unsigned char *pk);
int dropbear_ed25519_verify(const unsigned char *m, unsigned long mlen, const unsigned char *s, unsigned long slen,
                            const unsigned char *pk);
int crypto_kem_mlkem768_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_mlkem768_enc(unsigned char *c, unsigned char *k, const unsigned char *pk);
int crypto_kem_mlkem768_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk);
void dropbear_vms_algos_init(void);
/* the library's sntrup761 (the same names the Dropbear core calls) */
int crypto_kem_sntrup761_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_sntrup761_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_sntrup761_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
extern void vms_chacha20_block(unsigned char out[64], const unsigned char key[32], const unsigned char nonce[12], unsigned long counter);
extern int vms_ssh_chachapoly_encrypt(const unsigned char key[64], unsigned long sequence, const unsigned char *input,
                                      size_t payload_len, unsigned char *output, unsigned char tag[16]);

/* RNG the adapters expect from Dropbear: deterministic stand-in for the test */
static int kat_stream;                   /* nonzero: the bytes 0,1,2,... (the sntrup761 known answers) */
static unsigned int kat_counter;
void genrandom(unsigned char *buf, unsigned int len)
{
    static unsigned long x = 0x12345678UL;
    if (kat_stream) { while (len--) *buf++ = (unsigned char)(kat_counter++); return; }
    while (len--) { x = x * 1103515245UL + 12345UL; *buf++ = (unsigned char)(x >> 16); }
}

static int failures;
static void check(int ok, const char *what)
{
    if (!ok) { printf("FAIL %s\n", what); failures++; }
}

static int hexval(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static int unhex(unsigned char *out, const char *hex)
{
    int n = 0;
    while (hex[0] && hex[1]) { out[n++] = (unsigned char)(hexval(hex[0]) * 16 + hexval(hex[1])); hex += 2; }
    return n;
}
static int same(const unsigned char *a, const char *hex)
{
    unsigned char b[1200];
    int n = unhex(b, hex);
    return memcmp(a, b, (size_t)n) == 0;
}

static void test_hash_hmac(void)
{
    hash_state hs; hmac_state hm;
    unsigned char out[32], key[131], msg[80];
    unsigned long len = 32;
    int h;
    check(register_hash(&sha256_desc) >= 0, "register sha256");
    h = find_hash("sha256");
    check(h >= 0 && find_hash("md5") < 0, "find_hash");
    sha256_init(&hs); sha256_process(&hs, (const unsigned char *)"ab", 2); sha256_process(&hs, (const unsigned char *)"c", 1); sha256_done(&hs, out);
    check(same(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 abc");
    memset(key, 0x0b, 20);
    hmac_init(&hm, h, key, 20); hmac_process(&hm, (const unsigned char *)"Hi ", 3); hmac_process(&hm, (const unsigned char *)"There", 5);
    len = 32; check(hmac_done(&hm, out, &len) == CRYPT_OK && len == 32, "hmac done");
    check(same(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "hmac rfc4231 case 1");
    hmac_init(&hm, h, (const unsigned char *)"Jefe", 4); hmac_process(&hm, (const unsigned char *)"what do ya want for nothing?", 28);
    len = 32; hmac_done(&hm, out, &len);
    check(same(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "hmac rfc4231 case 2");
    memset(key, 0xaa, 131);
    memcpy(msg, "Test Using Larger Than Block-Size Key - Hash Key First", 54);
    hmac_init(&hm, h, key, 131); hmac_process(&hm, msg, 54);
    len = 32; hmac_done(&hm, out, &len);
    check(same(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"), "hmac rfc4231 case 6 (long key)");
    len = 8; hmac_init(&hm, h, key, 4);
    check(hmac_done(&hm, out, &len) == CRYPT_BUFFER_OVERFLOW, "hmac short buffer");
    check(hmac_init(&hm, 5, key, 4) != CRYPT_OK, "hmac bad hash index");
    check(sha1_desc.init(&hs) != CRYPT_OK, "sha1 is a failing dummy");
}

/* SHA-512 through the descriptor the sntrup761x25519-sha512 key exchange uses: lengths around
 * the 111/112 and 128-byte boundaries, fed in uneven pieces. Expected values: Python hashlib. */
static int sha512_matches(unsigned long n, const char *hex)
{
    static const unsigned long cut[3] = { 1, 127, 128 };
    unsigned char msg[1000], out[64];
    hash_state hs;
    unsigned long i, off = 0, k, piece;
    for (i = 0; i < n; i++) msg[i] = (unsigned char)((i * 7 + 3) & 255);
    if (sha512_desc.init(&hs) != CRYPT_OK) return 0;
    for (k = 0; off < n; k++) {
        piece = cut[k % 3];
        if (piece > n - off) piece = n - off;
        if (sha512_desc.process(&hs, msg + off, piece) != CRYPT_OK) return 0;
        off += piece;
    }
    if (sha512_desc.done(&hs, out) != CRYPT_OK) return 0;
    return same(out, hex);
}

static void test_sha512(void)
{
    check(sha512_matches(0, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"), "sha512 length 0");
    check(sha512_matches(3, "8853167ab14c043919981a6409307ef68b5b726f4b80dcab259daa24b7cabcb8b4bbfd3e2e36ed98465059661f672e6529cdcc673e7eabfa78dd3186745b112a"), "sha512 length 3");
    check(sha512_matches(111, "68cffa6d0d76f309c9ce0d35280939f8e25990c43b7b086ccdf709be35b07d4ddba599541ff2b1c19d34ea49aeafb9659adb7ac3c0b078bb30a22d57fc6687ef"), "sha512 length 111");
    check(sha512_matches(112, "d0865c524d1dddf7c23b799c413f5adcd7caefd3f66a9b49750ec81066012c25a8bcf94ddea6dc525691673097ca40e0101e897fc97218cfdb0704084e2bef4b"), "sha512 length 112");
    check(sha512_matches(127, "e0b6a20f1c0c88970a9340152cd5a1c1ecf3d3b8de55102741879438079473540133b812706e5dbec322c8c9523b6fc8c6d16ee626e87ad5fe3d2916afedc369"), "sha512 length 127");
    check(sha512_matches(128, "99b16f17aa0b969a5b8f08f367719d516e330ccd2660b6f0688ec031dbc783de50a1cd185a2568dba75070a2403d17d4741d163578515dfd2ff756ddfe4d47b1"), "sha512 length 128");
    check(sha512_matches(129, "a1556e29185778aa5991e34b8884c840d589f0fbb4b8ed590e51e9ac4eb03a008125000db2671f8fe7f485b59a77b518670078ecb41a54b4cd02a7f1d2ca4c6d"), "sha512 length 129");
    check(sha512_matches(255, "c2e3bb67012f9eb526202efa59997933f7d3e75e7ded738818bc27d94977f4573afddb1b2793745701e62affa3b7a1c8262c992a321f488a6b1942a4795bab98"), "sha512 length 255");
    check(sha512_matches(256, "e49c208e41556e859d1a52d14784a061c2d5ae2c8690a5360e9f9344f60861c1362a9ec05a9f08a4167b3da41bdd122a387413dd06976470e4beff5053f2ac71"), "sha512 length 256");
    check(sha512_matches(1000, "00e36fccf193e59697a92b5ab24666ce6326d7fa16bf10832d0991ddc591112e9dfa6a636950ed9c4d67344a760654c2ff7785e1d60094d651038735b5dccabd"), "sha512 length 1000");
}

/* sntrup761 and the sntrup761x25519-sha512 combination. With the coins 0,1,2,... the key pair,
 * ciphertext and shared secret are byte-identical to Dropbear's own sntrup761.c (the OpenSSH
 * compact code) built on a 64-bit host; the SHA-512 digests below were taken from that build.
 * The hybrid secret is SHA-512(K_PQ || K_CL), as kex-pqhybrid.c computes it, with K_CL the
 * RFC 7748 shared secret; its expected value is Python hashlib over those two strings. */
static int digest_is(const unsigned char *data, unsigned long len, const char *hex)
{
    hash_state hs; unsigned char d[64];
    sha512_desc.init(&hs); sha512_desc.process(&hs, data, len); sha512_desc.done(&hs, d);
    return same(d, hex);
}

static void test_sntrup761(void)
{
    static unsigned char pk[1158], sk[1763], ct[1039];
    unsigned char ss[32], dec[32], k_cl[32], k_out[64], hyb[64];
    hash_state hs;
    dropbear_vms_algos_init();
    kat_stream = 1; kat_counter = 0;
    check(crypto_kem_sntrup761_keypair(pk, sk) == 0, "sntrup761 keypair");
    check(crypto_kem_sntrup761_enc(ct, ss, pk) == 0, "sntrup761 encapsulate");
    check(crypto_kem_sntrup761_dec(dec, ct, sk) == 0 && memcmp(ss, dec, 32) == 0, "sntrup761 decapsulate agrees");
    kat_stream = 0;
    check(digest_is(pk, sizeof(pk), "d143b8a6705547a440b15918514fa8ff6f1771e8c2108903af0b58e99043c6183da58d74bcd936b5aef883bd5fe52637a7dd4d6c21d50979404c3e7db72ad3dc"), "sntrup761 public key matches upstream");
    check(digest_is(sk, sizeof(sk), "efcc05f1db546e2aac4e36c7c668320f9f3e62f016519309af6404fbd6a11c397a241412bb37daf09b67cd27ce6e49e25f9ae6d137fc464123e97cac5c05bf87"), "sntrup761 secret key matches upstream");
    check(digest_is(ct, sizeof(ct), "36f0c98faffd6c5f93356bce18b0772d7b342beb546888d53db9e47722e517f6e4ea78e5d383e44d7b7e4549bd737aade4bcc0749e3a3dd2fef5075bd005ecd8"), "sntrup761 ciphertext matches upstream");
    check(same(ss, "e07c3683d40f1cce4c13fd3d3f4f530ee3796ad6f841cf6c5f7a7cd842602513"), "sntrup761 shared secret matches upstream");
    ct[7] ^= 1;
    check(crypto_kem_sntrup761_dec(dec, ct, sk) == 0 && memcmp(ss, dec, 32) != 0, "sntrup761 tampered ciphertext gives a different secret");
    ct[7] ^= 1;

    unhex(k_cl, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");   /* RFC 7748 shared */
    memcpy(k_out, ss, 32); memcpy(k_out + 32, k_cl, 32);                                /* K_PQ || K_CL */
    sha512_desc.init(&hs); sha512_desc.process(&hs, k_out, 64); sha512_desc.done(&hs, hyb);
    check(same(hyb, "6fe6906115575a1c3ce6c0f0dcb8b962868837584f6ce71e943003020428fdb04f4fa7bebac6864df4518375c2a971861258cdb860cb885d14890bb018dae55e"), "sntrup761x25519-sha512 combined secret");
}

static void test_chacha_poly(void)
{
    chacha_state c1, c2; poly1305_state p;
    unsigned char key[64], iv[8], ref[256], got[256], nonce[12], in[100], enc[100], tag[16], mac[16];
    unsigned long maclen = 16;
    unsigned char hdr[4], full[104], out[104], libtag[16], mytag[16];
    int i;
    for (i = 0; i < 64; i++) key[i] = (unsigned char)(i * 7 + 1);
    for (i = 0; i < 8; i++) iv[i] = (unsigned char)(0xa0 + i);
    memset(nonce, 0, 4); memcpy(nonce + 4, iv, 8);
    /* streaming keystream in odd chunks equals the block function, counters 3.. */
    for (i = 0; i < 4; i++) vms_chacha20_block(ref + 64 * i, key, nonce, 3 + i);
    chacha_setup(&c1, key, 32, 20); chacha_ivctr64(&c1, iv, 8, 3);
    chacha_keystream(&c1, got, 7); chacha_keystream(&c1, got + 7, 70); chacha_keystream(&c1, got + 77, 51);
    check(memcmp(got, ref, 128) == 0, "chacha keystream chunks");
    /* crypt is XOR with the same stream, and ivctr64 restarts it */
    for (i = 0; i < 100; i++) in[i] = (unsigned char)i;
    chacha_ivctr64(&c1, iv, 8, 3); chacha_crypt(&c1, in, 100, enc);
    for (i = 0; i < 100; i++) check(enc[i] == (unsigned char)(in[i] ^ ref[i]), "chacha crypt xor");
    chacha_setup(&c2, key, 32, 20); chacha_ivctr64(&c2, iv, 8, 3); chacha_crypt(&c2, enc, 100, got);
    check(memcmp(got, in, 100) == 0, "chacha crypt roundtrip");
    check(chacha_setup(&c2, key, 16, 20) != CRYPT_OK && chacha_setup(&c2, key, 32, 8) != CRYPT_OK, "chacha bad args");
    /* poly1305, RFC 8439 2.5.2, fed in pieces */
    unhex(key, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    poly1305_init(&p, key, 32);
    poly1305_process(&p, (const unsigned char *)"Cryptographic Forum ", 20);
    poly1305_process(&p, (const unsigned char *)"Research Group", 14);
    check(poly1305_done(&p, mac, &maclen) == CRYPT_OK && maclen == 16, "poly done");
    check(same(mac, "a8061dc1305136c6c22b8baf0c0127a9"), "poly1305 rfc8439");
    (void)tag;
    /* the whole OpenSSH packet construction, replayed in the order Dropbear's
     * chachapoly.c uses, against the library's own implementation */
    for (i = 0; i < 64; i++) key[i] = (unsigned char)(i * 5 + 3);
    for (i = 0; i < 100; i++) full[4 + i] = (unsigned char)(i * 3);
    full[0] = 0; full[1] = 0; full[2] = 0; full[3] = 100;
    {
        unsigned long seq = 0x01020304UL;
        unsigned char seqbuf[8], pk[32];
        chacha_state main_st, head_st;
        poly1305_state ps;
        seqbuf[0] = seqbuf[1] = seqbuf[2] = seqbuf[3] = 0;
        STORE32H(seq, seqbuf + 4);
        chacha_setup(&main_st, key, 32, 20); chacha_setup(&head_st, key + 32, 32, 20);
        chacha_ivctr64(&main_st, seqbuf, 8, 0); chacha_keystream(&main_st, pk, 32);
        poly1305_init(&ps, pk, 32);
        chacha_ivctr64(&head_st, seqbuf, 8, 0); chacha_crypt(&head_st, full, 4, hdr);
        chacha_ivctr64(&main_st, seqbuf, 8, 1); chacha_crypt(&main_st, full + 4, 100, out + 4);
        memcpy(out, hdr, 4);
        maclen = 16; poly1305_process(&ps, out, 104); poly1305_done(&ps, mytag, &maclen);
        check(vms_ssh_chachapoly_encrypt(key, seq, full, 100, got, libtag) == 0, "library ssh chachapoly encrypt");
        check(memcmp(got, out, 104) == 0 && memcmp(libtag, mytag, 16) == 0, "dropbear chachapoly sequence matches the library");
    }
}

static void test_base64(void)
{
    char out[64];
    unsigned char bin[32];
    unsigned long n;
    const char *v[][2] = { {"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"} };
    int i;
    for (i = 0; i < 7; i++) {
        n = sizeof(out);
        check(base64_encode((const unsigned char *)v[i][0], (unsigned long)strlen(v[i][0]), out, &n) == CRYPT_OK && strcmp(out, v[i][1]) == 0 && n == strlen(v[i][1]), "base64 encode");
        n = sizeof(bin);
        check(base64_decode(v[i][1], (unsigned long)strlen(v[i][1]), bin, &n) == CRYPT_OK && n == strlen(v[i][0]) && memcmp(bin, v[i][0], n) == 0, "base64 decode");
    }
    n = 3; check(base64_encode((const unsigned char *)"foo", 3, out, &n) == CRYPT_BUFFER_OVERFLOW, "base64 encode overflow");
    n = sizeof(bin); check(base64_decode("Zm9v!mFy", 8, bin, &n) != CRYPT_OK, "base64 bad char");
    n = sizeof(bin); check(base64_decode("Zm9v\nYmFy", 9, bin, &n) == CRYPT_OK && n == 6, "base64 whitespace");
}

static void test_mp(void)
{
    mp_int a, b;
    unsigned char buf[40], big[33];
    size_t w;
    int i;
    mp_init(&a); mp_init(&b);
    check(mp_iszero(&a) && mp_count_bits(&a) == 0 && !mp_isneg(&a), "mp zero");
    check(mp_from_ubin(&a, (const unsigned char *)"\x00\x00\x01\x02", 4) == MP_OKAY && mp_count_bits(&a) == 9 && mp_ubin_size(&a) == 2, "mp from_ubin leading zeros");
    check(mp_to_ubin(&a, buf, sizeof(buf), &w) == MP_OKAY && w == 2 && buf[0] == 1 && buf[1] == 2, "mp to_ubin");
    check(mp_to_ubin(&a, buf, 1, &w) != MP_OKAY, "mp to_ubin too small");
    for (i = 0; i < 33; i++) big[i] = (unsigned char)(i == 0 ? 0x80 : i * 11);
    check(mp_from_ubin(&a, big, 33) == MP_OKAY && mp_count_bits(&a) == 264, "mp 264 bits");
    check(mp_to_ubin(&a, buf, sizeof(buf), &w) == MP_OKAY && w == 33 && memcmp(buf, big, 33) == 0, "mp 33-byte roundtrip");
    mp_from_ubin(&b, big, 33);
    check(mp_cmp(&a, &b) == MP_EQ, "mp cmp equal");
    big[32]++; mp_from_ubin(&b, big, 33);
    check(mp_cmp(&a, &b) == MP_LT && mp_cmp(&b, &a) == MP_GT, "mp cmp order");
    mp_from_ubin(&b, (const unsigned char *)"\x05", 1);
    check(mp_cmp_d(&b, 5) == MP_EQ && mp_cmp_d(&b, 4) == MP_GT && mp_cmp_d(&b, 6) == MP_LT && mp_cmp_d(&a, 5) == MP_GT, "mp cmp_d");
    mp_zero(&b);
    check(mp_iszero(&b) && mp_cmp_d(&b, 0) == MP_EQ && mp_cmp_d(&b, 1) == MP_LT, "mp zeroed");
    mp_from_ubin(&b, (const unsigned char *)"", 0);
    check(mp_iszero(&b), "mp from empty");
    mp_clear(&a); mp_clear(&b);
}

static void test_algos(void)
{
    unsigned char a_sk[32], b_sk[32], a_pk[32], b_pk[32], s1[32], s2[32], base[32], sk[32], pk[32], sig[64], msg[1];
    unsigned long slen;
    unsigned char kpk[1184], ksk[2400], kct[1088], ks1[32], ks2[32];
    memset(base, 0, 32); base[0] = 9;
    unhex(a_sk, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex(b_sk, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    dropbear_curve25519_scalarmult(a_pk, a_sk, base); dropbear_curve25519_scalarmult(b_pk, b_sk, base);
    check(same(a_pk, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), "x25519 rfc7748 alice public");
    check(same(b_pk, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"), "x25519 rfc7748 bob public");
    dropbear_curve25519_scalarmult(s1, a_sk, b_pk); dropbear_curve25519_scalarmult(s2, b_sk, a_pk);
    check(memcmp(s1, s2, 32) == 0 && same(s1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"), "x25519 rfc7748 shared");

    unhex(sk, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    unhex(pk, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    dropbear_ed25519_sign(msg, 0, sig, &slen, sk, pk);
    check(slen == 64 && same(sig, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), "ed25519 rfc8032 test 1 signature");
    check(dropbear_ed25519_verify(msg, 0, sig, 64, pk) == 0, "ed25519 verify good");
    sig[10] ^= 1;
    check(dropbear_ed25519_verify(msg, 0, sig, 64, pk) != 0, "ed25519 verify bad signature");
    sig[10] ^= 1; msg[0] = 0x72;
    check(dropbear_ed25519_verify(msg, 1, sig, 64, pk) != 0, "ed25519 verify wrong message");
    check(dropbear_ed25519_verify(msg, 0, sig, 63, pk) != 0, "ed25519 verify short signature");
    unhex(sk, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    unhex(pk, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    dropbear_ed25519_sign(msg, 1, sig, &slen, sk, pk);
    check(same(sig, "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"), "ed25519 rfc8032 test 2 signature");

    check(crypto_kem_mlkem768_keypair(kpk, ksk) == 0, "mlkem keypair");
    check(crypto_kem_mlkem768_enc(kct, ks1, kpk) == 0 && crypto_kem_mlkem768_dec(ks2, kct, ksk) == 0 && memcmp(ks1, ks2, 32) == 0, "mlkem enc/dec agree");
    kct[5] ^= 1;
    check(crypto_kem_mlkem768_dec(ks2, kct, ksk) == 0 && memcmp(ks1, ks2, 32) != 0, "mlkem tampered ciphertext gives a different secret");
}

int main(void)
{
    test_hash_hmac();
    test_sha512();
    test_chacha_poly();
    test_base64();
    test_mp();
    test_algos();
    test_sntrup761();
    if (failures) { printf("DROPBEAR SHIM KAT FAIL (%d)\n", failures); return 1; }
    printf("DROPBEAR SHIM KAT PASS\n");
    return 0;
}
