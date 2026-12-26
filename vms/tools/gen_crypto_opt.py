#!/usr/bin/env python3
"""Regenerate the straight-line code used by the VAX crypto optimizations.

  chacha_vax.mar    ChaCha20 block, ROTL based        (vms/crypto/vax/)
  poly1305_vax.mar  Poly1305 26-bit limb blocks, EMUL  (vms/crypto/vax/)
  keccak round      body of keccak_f() in mlkem768/fips202_32.c (printed)

Usage: gen_crypto_opt.py [--check]   (--check fails if checked-in files differ)
The simulator test (vms/tools/test_vax_mar.py) executes the .mar output.
"""
import os, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VAXDIR = os.path.join(ROOT, "crypto", "vax")


def chacha_mar():
    W = lambda i: "R%d" % i if i < 12 else "%d(SP)" % ((i - 12) * 4)

    def qr(a, b, c, d):
        A, B, C, D = W(a), W(b), W(c), W(d)
        return ["ADDL2   %s,%s" % (B, A), "XORL2   %s,%s" % (A, D), "ROTL    #16,%s,%s" % (D, D),
                "ADDL2   %s,%s" % (D, C), "XORL2   %s,%s" % (C, B), "ROTL    #12,%s,%s" % (B, B),
                "ADDL2   %s,%s" % (B, A), "XORL2   %s,%s" % (A, D), "ROTL    #8,%s,%s" % (D, D),
                "ADDL2   %s,%s" % (D, C), "XORL2   %s,%s" % (C, B), "ROTL    #7,%s,%s" % (B, B)]
    qrs = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
    o = ["""        .TITLE  CHACHA_VAX - ChaCha20 block function for VAX
        .IDENT  /V1.0/
;
; void vms_chacha_block_words(unsigned char out[64], const unsigned char key[32],
;                             uint32 w12, uint32 w13, uint32 w14, uint32 w15)
;
; Computes one ChaCha20 block (20 rounds, final feed-forward add).  The round
; body is generated straight-line code (8 quarter-rounds per double round).
; x0..x11 live in R0..R11, x12..x15 (always the 'd' word of a quarter-round)
; live on the stack; ROTL replaces the ashl+extzv+bisl3 sequence DEC C emits.
;
        .PSECT  CHACHA_CODE,EXE,NOWRT,PIC,SHR,LONG
        .ENTRY  VMS_CHACHA_BLOCK_WORDS,^M<R2,R3,R4,R5,R6,R7,R8,R9,R10,R11>
        SUBL2   #68,SP                  ; 0..12 x12..x15, 16 counter, 20..64 spill
        MOVL    #^X61707865,R0
        MOVL    #^X3320646E,R1
        MOVL    #^X79622D32,R2
        MOVL    #^X6B206574,R3
        MOVL    8(AP),R11               ; key pointer
        MOVL    (R11),R4
        MOVL    4(R11),R5
        MOVL    8(R11),R6
        MOVL    12(R11),R7
        MOVL    16(R11),R8
        MOVL    20(R11),R9
        MOVL    24(R11),R10
        MOVL    28(R11),R11
        MOVL    12(AP),0(SP)            ; x12
        MOVL    16(AP),4(SP)            ; x13
        MOVL    20(AP),8(SP)            ; x14
        MOVL    24(AP),12(SP)           ; x15
        MOVL    #10,16(SP)
10$:"""]
    for q in qrs:
        o += ["        " + l for l in qr(*q)]
    o.append("""        DECL    16(SP)
        BEQL    20$
        BRW     10$
20$:""")
    o += ["        MOVL    R%d,%d(SP)" % (i, 20 + 4 * i) for i in range(12)]
    o.append("        MOVL    4(AP),R0                ; out\n        MOVL    8(AP),R1                ; key")
    for i, c in enumerate(["61707865", "3320646E", "79622D32", "6B206574"]):
        o.append("        ADDL3   #^X%s,%d(SP),%d(R0)" % (c, 20 + 4 * i, 4 * i))
    for j in range(8):
        o.append("        ADDL3   %d(SP),%d(R1),%d(R0)" % (20 + 4 * (4 + j), 4 * j, 16 + 4 * j))
    for k in range(4):
        o.append("        ADDL3   %d(SP),%d(AP),%d(R0)" % (4 * k, 12 + 4 * k, 48 + 4 * k))
    o.append("        RET\n        .END")
    return "\n".join(o) + "\n"


def poly_mar():
    H = ["R2", "R3", "R4", "R5", "R6"]
    r = lambda i: "%d(R7)" % (4 * i)
    s = lambda i: "%d(R7)" % (20 + 4 * i)
    N = lambda i: "%d(SP)" % (4 * i)
    o = ["""        .TITLE  POLY1305_VAX - Poly1305 block function for VAX (26-bit limbs, EMUL)
        .IDENT  /V1.0/
;
; void vms_poly1305_blocks(poly1305_state_internal_t *st,
;                          const unsigned char *m, size_t bytes)
;
; Processes whole 16-byte blocks: h = (h + m) * r mod 2^130-5 with five 26-bit
; limbs.  EMUL gives the 32x32->64 products DEC C cannot express (25 EMUL per
; block instead of 100 MULL3 for 13-bit limbs).  State layout (longwords):
;   r[5] @0, s[5]=5*r @20, h[5] @40, pad[4] @60, leftover @76,
;   buffer[16] @80, final @96.
; Registers: R2..R6 h0..h4, R7 state, R8:R9 accumulator d, R10:R11 product,
; R0 carry, R1 message pointer.  Temporaries on the stack: N0..N4 @0..16,
; HIBIT @20.  Product/carry body is generated straight-line code.
;
        .PSECT  POLY1305_CODE,EXE,NOWRT,PIC,SHR,LONG
        .ENTRY  VMS_POLY1305_BLOCKS,^M<R2,R3,R4,R5,R6,R7,R8,R9,R10,R11>
        SUBL2   #24,SP
        MOVL    4(AP),R7                ; st
        MOVL    40(R7),R2
        MOVL    44(R7),R3
        MOVL    48(R7),R4
        MOVL    52(R7),R5
        MOVL    56(R7),R6
        CLRL    20(SP)
        TSTB    96(R7)                  ; final?
        BNEQ    5$
        MOVL    #^X1000000,20(SP)       ; hibit = 1<<24 unless final block
5$:     CMPL    12(AP),#16
        BGEQU   10$
        BRW     90$
10$:    MOVL    8(AP),R1                ; message pointer
        BICL3   #^XFC000000,(R1),R0     ; h0 += m[0..3] & 0x3ffffff
        ADDL2   R0,R2
        EXTZV   #2,#26,3(R1),R0         ; h1 += (m[3..6] >> 2) & 0x3ffffff
        ADDL2   R0,R3
        EXTZV   #4,#26,6(R1),R0
        ADDL2   R0,R4
        EXTZV   #6,#26,9(R1),R0
        ADDL2   R0,R5
        EXTZV   #8,#24,12(R1),R0        ; h4 += (m[12..15] >> 8) | hibit
        BISL2   20(SP),R0
        ADDL2   R0,R6"""]
    for i in range(5):
        terms = [(j, r(i - j) if j <= i else s(i + 5 - j)) for j in range(5)]
        o.append("        ; d%d" % i)
        j, c = terms[0]
        o.append("        EMUL    %s,%s,#0,R8" % (H[j], c))
        if i > 0:
            o.append("        ADDL2   R0,R8                   ; + carry from previous limb")
            o.append("        ADWC    #0,R9")
        for j, c in terms[1:]:
            o.append("        EMUL    %s,%s,#0,R10" % (H[j], c))
            o.append("        ADDL2   R10,R8")
            o.append("        ADWC    R11,R9")
        o.append("        ASHQ    #-26,R8,R0              ; carry = d >> 26")
        o.append("        BICL3   #^XFC000000,R8,%s" % N(i))
    o.append("""        MULL2   #5,R0                   ; h0 = n0 + 5*carry
        ADDL3   R0,0(SP),R2
        EXTZV   #26,#6,R2,R0            ; carry = h0 >> 26
        BICL2   #^XFC000000,R2
        ADDL3   R0,4(SP),R3             ; h1 = n1 + carry
        MOVL    8(SP),R4
        MOVL    12(SP),R5
        MOVL    16(SP),R6
        ADDL2   #16,8(AP)
        SUBL2   #16,12(AP)
        CMPL    12(AP),#16
        BLSSU   90$
        BRW     10$
90$:    MOVL    R2,40(R7)
        MOVL    R3,44(R7)
        MOVL    R4,48(R7)
        MOVL    R5,52(R7)
        MOVL    R6,56(R7)
        RET
        .END""")
    return "\n".join(o) + "\n"


def keccak_round():
    rho = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
    L = []

    def rol(dst, src, n):
        n %= 64
        sl, sh = "%s.lo" % src, "%s.hi" % src
        if n >= 32:
            sl, sh = sh, sl
            n -= 32
        if n == 0:
            return ["%s.lo = %s;" % (dst, sl), "%s.hi = %s;" % (dst, sh)]
        return ["%s.lo = (%s << %d) | (%s >> %d);" % (dst, sl, n, sh, 32 - n),
                "%s.hi = (%s << %d) | (%s >> %d);" % (dst, sh, n, sl, 32 - n)]
    for x in range(5):
        for w in ("lo", "hi"):
            L.append("c%d.%s = a[%d].%s ^ a[%d].%s ^ a[%d].%s ^ a[%d].%s ^ a[%d].%s;" %
                     (x, w, x, w, x + 5, w, x + 10, w, x + 15, w, x + 20, w))
    for x in range(5):
        p, q = (x + 4) % 5, (x + 1) % 5
        L.append("d%d.lo = c%d.lo ^ ((c%d.lo << 1) | (c%d.hi >> 31));" % (x, p, q, q))
        L.append("d%d.hi = c%d.hi ^ ((c%d.hi << 1) | (c%d.lo >> 31));" % (x, p, q, q))
    for x in range(5):
        for y in range(5):
            i = x + 5 * y
            L.append("a[%d].lo ^= d%d.lo; a[%d].hi ^= d%d.hi;" % (i, x, i, x))
    for x in range(5):
        for y in range(5):
            i = x + 5 * y
            j = y + 5 * ((2 * x + 3 * y) % 5)
            L += rol("b[%d]" % j, "a[%d]" % i, rho[i])
    for y in range(5):
        for x in range(5):
            i = x + 5 * y
            i1 = (x + 1) % 5 + 5 * y
            i2 = (x + 2) % 5 + 5 * y
            L.append("a[%d].lo = b[%d].lo ^ (~b[%d].lo & b[%d].lo);" % (i, i, i1, i2))
            L.append("a[%d].hi = b[%d].hi ^ (~b[%d].hi & b[%d].hi);" % (i, i, i1, i2))
    return "\n".join("        " + l for l in L)


def main():
    outs = {"chacha_vax.mar": chacha_mar(), "poly1305_vax.mar": poly_mar()}
    kfile = os.path.join(ROOT, "src", "libtomcrypt", "mlkem768", "fips202_32.c")
    bad = 0
    for name, text in outs.items():
        path = os.path.join(VAXDIR, name)
        if "--check" in sys.argv:
            if open(path).read() != text:
                print("DIFFERS:", name); bad = 1
            else:
                print("ok:", name)
        else:
            open(path, "w").write(text); print("wrote", path)
    body = keccak_round()
    if "--check" in sys.argv:
        if body not in open(kfile).read():
            print("DIFFERS: keccak round body in fips202_32.c"); bad = 1
        else:
            print("ok: keccak round body")
    else:
        print("Keccak round body (paste into keccak_f in fips202_32.c):\n" + body)
    return bad


if __name__ == "__main__":
    sys.exit(main())
