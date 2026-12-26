/*
	poly1305 with five 26-bit limbs (the poly1305-donna-32 algorithm), for VAX.

	DEC C on VAX has no 64-bit integer, so the 32x32->64 products live in
	MACRO-32 (vms/crypto/vax/poly1305_vax.mar, VMS_POLY1305_BLOCKS)
	using EMUL.  Init and finish only need 32-bit arithmetic and stay in C.
	On other hosts poly1305_blocks is a plain C reference using
	unsigned long long, so the algorithm and state layout can be tested off
	target.  The field offsets below are used by the assembler routine:
	r @0, s=5*r @20, h @40, pad @60, leftover @76, buffer @80, final @96.
*/

#if defined(_MSC_VER)
	#define POLY1305_NOINLINE __declspec(noinline)
#elif defined(__GNUC__)
	#define POLY1305_NOINLINE __attribute__((noinline))
#else
	#define POLY1305_NOINLINE
#endif

#define poly1305_block_size 16

typedef struct poly1305_state_internal_t {
	unsigned int r[5];
	unsigned int s[5];      /* 5*r[i]; s[0] unused */
	unsigned int h[5];
	unsigned int pad[4];
	unsigned int leftover;
	unsigned char buffer[poly1305_block_size];
	unsigned char final;
} poly1305_state_internal_t;

/* vax/poly1305_vax.mar hardcodes these offsets; fail the build if they drift. */
typedef char poly1305_vax_off_s[offsetof(poly1305_state_internal_t, s) == 20 ? 1 : -1];
typedef char poly1305_vax_off_h[offsetof(poly1305_state_internal_t, h) == 40 ? 1 : -1];
typedef char poly1305_vax_off_pad[offsetof(poly1305_state_internal_t, pad) == 60 ? 1 : -1];
typedef char poly1305_vax_off_left[offsetof(poly1305_state_internal_t, leftover) == 76 ? 1 : -1];
typedef char poly1305_vax_off_buf[offsetof(poly1305_state_internal_t, buffer) == 80 ? 1 : -1];
typedef char poly1305_vax_off_final[offsetof(poly1305_state_internal_t, final) == 96 ? 1 : -1];

#define P26 0x3ffffffU

static unsigned int
U8TO32(const unsigned char *p) {
	return ((unsigned int)p[0]) | ((unsigned int)p[1] << 8) |
	       ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static void
U32TO8(unsigned char *p, unsigned int v) {
	p[0] = (unsigned char)(v      );
	p[1] = (unsigned char)(v >>  8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

void
poly1305_init(poly1305_context *ctx, const unsigned char key[32]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	unsigned int i;

	/* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
	st->r[0] = (U8TO32(&key[ 0])     ) & 0x3ffffffU;
	st->r[1] = (U8TO32(&key[ 3]) >> 2) & 0x3ffff03U;
	st->r[2] = (U8TO32(&key[ 6]) >> 4) & 0x3ffc0ffU;
	st->r[3] = (U8TO32(&key[ 9]) >> 6) & 0x3f03fffU;
	st->r[4] = (U8TO32(&key[12]) >> 8) & 0x00fffffU;
	st->s[0] = 0;
	for (i = 1; i < 5; i++)
		st->s[i] = st->r[i] * 5U;
	for (i = 0; i < 5; i++)
		st->h[i] = 0;
	for (i = 0; i < 4; i++)
		st->pad[i] = U8TO32(&key[16 + 4 * i]);
	st->leftover = 0;
	st->final = 0;
}

#if defined(__VAX) || defined(__vax) || defined(vax)
/* MACRO-32; external names are upper-cased by VAX C. */
void vms_poly1305_blocks(poly1305_state_internal_t *st,
                         const unsigned char *m, size_t bytes);
#define poly1305_blocks vms_poly1305_blocks
#else
static void
poly1305_blocks(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	const unsigned int hibit = (st->final) ? 0U : (1U << 24);
	unsigned int r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	unsigned int s1 = st->s[1], s2 = st->s[2], s3 = st->s[3], s4 = st->s[4];
	unsigned int h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	unsigned long long d0, d1, d2, d3, d4;
	unsigned int c;

	while (bytes >= poly1305_block_size) {
		h0 += (U8TO32(m +  0)     ) & P26;
		h1 += (U8TO32(m +  3) >> 2) & P26;
		h2 += (U8TO32(m +  6) >> 4) & P26;
		h3 += (U8TO32(m +  9) >> 6) & P26;
		h4 += (U8TO32(m + 12) >> 8) | hibit;

		d0 = (unsigned long long)h0*r0 + (unsigned long long)h1*s4 + (unsigned long long)h2*s3 + (unsigned long long)h3*s2 + (unsigned long long)h4*s1;
		d1 = (unsigned long long)h0*r1 + (unsigned long long)h1*r0 + (unsigned long long)h2*s4 + (unsigned long long)h3*s3 + (unsigned long long)h4*s2;
		d2 = (unsigned long long)h0*r2 + (unsigned long long)h1*r1 + (unsigned long long)h2*r0 + (unsigned long long)h3*s4 + (unsigned long long)h4*s3;
		d3 = (unsigned long long)h0*r3 + (unsigned long long)h1*r2 + (unsigned long long)h2*r1 + (unsigned long long)h3*r0 + (unsigned long long)h4*s4;
		d4 = (unsigned long long)h0*r4 + (unsigned long long)h1*r3 + (unsigned long long)h2*r2 + (unsigned long long)h3*r1 + (unsigned long long)h4*r0;

		c = (unsigned int)(d0 >> 26); h0 = (unsigned int)d0 & P26;
		d1 += c;      c = (unsigned int)(d1 >> 26); h1 = (unsigned int)d1 & P26;
		d2 += c;      c = (unsigned int)(d2 >> 26); h2 = (unsigned int)d2 & P26;
		d3 += c;      c = (unsigned int)(d3 >> 26); h3 = (unsigned int)d3 & P26;
		d4 += c;      c = (unsigned int)(d4 >> 26); h4 = (unsigned int)d4 & P26;
		h0 += c * 5U; c = h0 >> 26;                 h0 &= P26;
		h1 += c;

		m += poly1305_block_size;
		bytes -= poly1305_block_size;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}
#endif

POLY1305_NOINLINE void
poly1305_finish(poly1305_context *ctx, unsigned char mac[16]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	unsigned int h0, h1, h2, h3, h4, c;
	unsigned int g0, g1, g2, g3, g4;
	unsigned int mask, w, carry, t;
	unsigned int i;

	/* process the remaining block */
	if (st->leftover) {
		i = st->leftover;
		st->buffer[i++] = 1;
		for (; i < poly1305_block_size; i++)
			st->buffer[i] = 0;
		st->final = 1;
		poly1305_blocks(st, st->buffer, poly1305_block_size);
	}

	/* fully carry h */
	h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];
	c = h1 >> 26; h1 &= P26;
	h2 += c;     c = h2 >> 26; h2 &= P26;
	h3 += c;     c = h3 >> 26; h3 &= P26;
	h4 += c;     c = h4 >> 26; h4 &= P26;
	h0 += c * 5U; c = h0 >> 26; h0 &= P26;
	h1 += c;

	/* compute h + -p */
	g0 = h0 + 5U; c = g0 >> 26; g0 &= P26;
	g1 = h1 + c;  c = g1 >> 26; g1 &= P26;
	g2 = h2 + c;  c = g2 >> 26; g2 &= P26;
	g3 = h3 + c;  c = g3 >> 26; g3 &= P26;
	g4 = h4 + c - (1U << 26);

	/* select h if h < p, or h + -p if h >= p */
	mask = (g4 >> 31) - 1U;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	/* h = h % (2^128) */
	g0 = (h0      ) | (h1 << 26);
	g1 = (h1 >>  6) | (h2 << 20);
	g2 = (h2 >> 12) | (h3 << 14);
	g3 = (h3 >> 18) | (h4 <<  8);
	g0 &= 0xffffffffU; g1 &= 0xffffffffU; g2 &= 0xffffffffU; g3 &= 0xffffffffU;

	/* mac = (h + pad) % (2^128), 32-bit add with explicit carry */
	w = g0 + st->pad[0]; carry = (w < g0) ? 1U : 0U;
	U32TO8(mac + 0, w);
	t = g1 + st->pad[1]; c = (t < g1) ? 1U : 0U;
	w = t + carry; c |= (w < t) ? 1U : 0U; carry = c;
	U32TO8(mac + 4, w);
	t = g2 + st->pad[2]; c = (t < g2) ? 1U : 0U;
	w = t + carry; c |= (w < t) ? 1U : 0U; carry = c;
	U32TO8(mac + 8, w);
	t = g3 + st->pad[3];
	w = t + carry;
	U32TO8(mac + 12, w);

	/* zero out the state */
	for (i = 0; i < 5; i++) { st->h[i] = 0; st->r[i] = 0; st->s[i] = 0; }
	for (i = 0; i < 4; i++) st->pad[i] = 0;
}
