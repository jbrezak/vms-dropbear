#!/usr/bin/env python3
"""Execute the generated VAX MACRO-32 crypto kernels in a small VAX instruction
simulator (vms/tools/vaxsim.py) and compare against independent references:
ChaCha20 block vs a Python RFC 8439 block; Poly1305 vs big-integer arithmetic.
This checks the generated code and the simulator's reading of the instruction
semantics; the authoritative test is crypto_kat on a real VAX.
"""
import os, random, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vaxsim import CPU, M32

VAXDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crypto", "vax")


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def ref_block(key, w):
    s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] + list(struct.unpack('<8I', key)) + list(w)
    x = s[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & M32; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & M32; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & M32; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & M32; x[b] = rotl(x[b] ^ x[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return b''.join(struct.pack('<I', (x[i] + s[i]) & M32) for i in range(16))


def test_chacha():
    for _ in range(8):
        key = bytes(random.randrange(256) for _ in range(32))
        w = [random.getrandbits(32) for _ in range(4)]
        c = CPU(os.path.join(VAXDIR, 'chacha_vax.mar'))
        kp, op = 0x2000, 0x3003          # unaligned output on purpose
        for i, b in enumerate(key):
            c.mem[kp + i] = b
        c.run([op, kp] + w)
        got = bytes(c.mem.get(op + i, 0) for i in range(64))
        assert got == ref_block(key, w), 'chacha mismatch'
    print('chacha_vax.mar OK')


P = (1 << 130) - 5


def ref_poly(r, msg):
    h = 0
    for i in range(0, len(msg), 16):
        h = ((h + int.from_bytes(msg[i:i + 16], 'little') + (1 << 128)) * r) % P
    return h


def test_poly():
    for t in range(60):
        key = bytes(random.randrange(256) for _ in range(16))
        r = int.from_bytes(key, 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
        nb = random.randrange(1, 14)
        msg = bytes(random.randrange(256) for _ in range(16 * nb))
        if t % 5 == 0:
            msg = b'\xff' * (16 * nb)
        rl = [(r >> (26 * i)) & 0x3ffffff for i in range(5)]
        S, MP = 0x4000, 0x6001           # unaligned message on purpose
        c = CPU(os.path.join(VAXDIR, 'poly1305_vax.mar'))
        for i, x in enumerate(rl):
            c.wl(S + 4 * i, x)
        for i in range(1, 5):
            c.wl(S + 20 + 4 * i, 5 * rl[i])
        c.mem[S + 96] = 0                # final = 0
        for i, b in enumerate(msg):
            c.mem[MP + i] = b
        c.run([S, MP, len(msg)])
        h = sum(c.rl(S + 40 + 4 * i) << (26 * i) for i in range(5)) % P
        assert h == ref_poly(r, msg), 'poly mismatch (trial %d)' % t
    print('poly1305_vax.mar OK')


if __name__ == '__main__':
    test_chacha()
    test_poly()
