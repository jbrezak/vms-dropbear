# 32-bit cryptography for VAX

ChaCha20-Poly1305 (RFC 8439 and the OpenSSH packet form), ML-KEM-768, sntrup761, X25519, Ed25519 and SHA-512, using only 8-, 16- and
32-bit arithmetic: DEC C on the VAX has no 64-bit integer type. Built as the `libtomcrypt` object library; independent of
LibTomCrypt and LibTomMath.

## SSHv2 protocol references

The SSHv2 RFCs and OpenSSH define the protocol behavior for this work:

- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html) defines SSH
  transport packets, negotiation, key exchange, and key derivation.
- [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731.html) defines
  `curve25519-sha256`. SSH callers must reject a 32-byte peer public key
  that produces an all-zero X25519 shared secret. Use
  `compact_x25519_shared_checked`; the caller must check the wire length.
- [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html) defines
  `ssh-ed25519` public-key and signature encoding. This library operates on
  the raw 32-byte public key and 64-byte signature, not their SSH `string`
  wrappers.
- [RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html) defines
  `sntrup761x25519-sha512` and the OpenSSH alias. Its hybrid shared secret
  is SHA-512(sntrup761 secret || X25519 secret), encoded as an SSH `string`.
- [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) defines
  `mlkem768x25519-sha256`. Its hybrid shared secret is SHA-256(ML-KEM secret
  || X25519 secret), with the X25519 secret converted as specified there.
- [OpenSSH PROTOCOL](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL)
  and its KEX and cipher implementations specify deployed extensions,
  including `chacha20-poly1305@openssh.com`. This packet construction is
  distinct from RFC 8439 AEAD.

[libsodium](https://github.com/jedisct1/libsodium) is an additional
implementation reference for [X25519 shared-secret validation](https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_scalarmult/curve25519/scalarmult_curve25519.c),
[strict Ed25519 verification](https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_sign/ed25519/ref10/open.c),
and [IETF ChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305).
Its IETF AEAD is the RFC 8439 construction; OpenSSH's SSH packet cipher has
a different nonce, key split, and packet-length treatment.

The library supplies primitives and the OpenSSH packet cipher; framing, hybrid combiners, exchange hashing and key derivation are
Dropbear's.

## Sources and changes

- `compact25519/` is from [compact25519](https://github.com/DavyLandman/compact25519)
  under CC0/public domain. Its byte-limb X25519 and Ed25519 arithmetic is
  retained. We mask X25519 input's high bit, reject noncanonical and small
  order Ed25519 points and out-of-range signature scalars, and replace its
  64-bit SHA-512 with a 32-bit word-pair version following
  [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234.html).
- `poly1305_donna/` is based on [poly1305-donna](https://github.com/floodyberry/poly1305-donna),
  offered under MIT or public domain: the 16-bit limb implementation is the
  portable default, and on VAX `poly1305-donna-vax.h` uses 26-bit limbs with a
  MACRO-32 `EMUL` block routine (`vax/poly1305_vax.mar`). `chacha20poly1305_32.c` supplies ChaCha20 and
  RFC 8439 AEAD plus the [OpenSSH](https://github.com/openssh/openssh-portable/blob/master/cipher-chachapoly.c)
  packet construction.
- `mlkem768/` is based on [PQClean ML-KEM-768 clean](https://github.com/PQClean/PQClean/tree/master/crypto_kem/ml-kem-768/clean),
  with its license in `mlkem768/LICENSE`. The Keccak implementation uses
  pairs of 32-bit words, the integer division in `polyvec.c` uses 32-bit
  operations, and exported names were shortened for VAX C's 31-character
  limit.
- `sntrup761.c` is the compact public-domain sntrup761 KEM also present
  in Dropbear's source distribution. Its 64-bit sorting helpers were
  replaced with 32-bit arithmetic. OpenSSH's
  [sntrup761 hybrid KEX](https://github.com/openssh/openssh-portable/blob/master/kexsntrup761x25519.c)
  and [ML-KEM hybrid KEX](https://github.com/openssh/openssh-portable/blob/master/kexmlkem768x25519.c)
  are protocol references; this library supplies primitives, not the
  complete SSH key exchange.

`mlkem768/vms_random.h` exposes `vms_crypto_set_random(callback, context)`.
Install a cryptographically secure random-byte callback before using
nondeterministic KEM key generation or encapsulation. The default callback
aborts if no provider is installed.

## Verification

`crypto_kat.c` checks SHA-512, RFC 7748 X25519, rejection of an all-zero shared secret, RFC 8032 Ed25519 including malformed
signatures, Poly1305, the RFC 8439 AEAD, the OpenSSH packet cipher, SHA3/SHAKE, ML-KEM-768 and sntrup761. On the VAX it is the
`crypto_kat` target and prints `CRYPTO KAT PASS`. On a development machine, from this directory:

```sh
clang -std=c99 -O1 -w -I . compact25519/c25519/*.c compact25519/compact_*.c poly1305_donna/poly1305-donna.c \
  chacha20poly1305_32.c mlkem768/*.c sntrup761.c crypto_kat.c -o /tmp/crypto-kat && /tmp/crypto-kat
```

`vax/chacha_vax.mar` and `vax/poly1305_vax.mar` are MACRO-32 kernels for the ChaCha20 block function and Poly1305. They are generated
by `vms/tools/gen_crypto_opt.py` and checked by `vms/tools/test_vax_mar.py`; edit the generator, not the output. The `crypto_perf`
and `crypto_pq_perf` targets time the primitives.

A caller of the key-generation or encapsulation functions must first install a random source with `vms_crypto_set_random()`
(`mlkem768/vms_random.h`); without one the library aborts.
