/*
	poly1305 implementation using 16 bit * 16 bit = 32 bit multiplication and 32 bit addition
*/

#if defined(_MSC_VER)
	#define POLY1305_NOINLINE __declspec(noinline)
#elif defined(__GNUC__)
	#define POLY1305_NOINLINE __attribute__((noinline))
#else
	#define POLY1305_NOINLINE
#endif

#define poly1305_block_size 16

/* 17 + sizeof(size_t) + 18*sizeof(unsigned short) */
typedef struct poly1305_state_internal_t {
	unsigned char buffer[poly1305_block_size];
	size_t leftover;
	unsigned short r[10];
	unsigned int R[10];  /* 32-bit r, widened for MULL on VAX */
	unsigned int R5[10]; /* 5*r */
	unsigned short h[10];
	unsigned short pad[8];
	unsigned char final;
} poly1305_state_internal_t;

/* interpret two 8 bit unsigned integers as a 16 bit unsigned integer in little endian */
static unsigned short
U8TO16(const unsigned char *p) {
	return
		(((unsigned short)(p[0] & 0xff)      ) |
	     ((unsigned short)(p[1] & 0xff) <<  8));
}

/* store a 16 bit unsigned integer as two 8 bit unsigned integers in little endian */
static void
U16TO8(unsigned char *p, unsigned short v) {
	p[0] = (v      ) & 0xff;
	p[1] = (v >>  8) & 0xff;
}

void
poly1305_init(poly1305_context *ctx, const unsigned char key[32]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	unsigned short t0,t1,t2,t3,t4,t5,t6,t7;
	size_t i;

	/* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
	t0 = U8TO16(&key[ 0]); st->r[0] = ( t0                    ) & 0x1fff;
	t1 = U8TO16(&key[ 2]); st->r[1] = ((t0 >> 13) | (t1 <<  3)) & 0x1fff;
	t2 = U8TO16(&key[ 4]); st->r[2] = ((t1 >> 10) | (t2 <<  6)) & 0x1f03;
	t3 = U8TO16(&key[ 6]); st->r[3] = ((t2 >>  7) | (t3 <<  9)) & 0x1fff;
	t4 = U8TO16(&key[ 8]); st->r[4] = ((t3 >>  4) | (t4 << 12)) & 0x00ff;
	                       st->r[5] = ((t4 >>  1)             ) & 0x1ffe;
	t5 = U8TO16(&key[10]); st->r[6] = ((t4 >> 14) | (t5 <<  2)) & 0x1fff;
	t6 = U8TO16(&key[12]); st->r[7] = ((t5 >> 11) | (t6 <<  5)) & 0x1f81;
	t7 = U8TO16(&key[14]); st->r[8] = ((t6 >>  8) | (t7 <<  8)) & 0x1fff;
	                       st->r[9] = ((t7 >>  5)             ) & 0x007f;

	for (i = 0; i < 10; i++) {
		st->R[i] = st->r[i];
		st->R5[i] = 5UL * st->r[i];
	}

	/* h = 0 */
	for (i = 0; i < 10; i++)
		st->h[i] = 0;

	/* save pad for later */
	for (i = 0; i < 8; i++)
		st->pad[i] = U8TO16(&key[16 + (2 * i)]);

	st->leftover = 0;
	st->final = 0;
}

static void
poly1305_blocks(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	const unsigned long hibit = (st->final) ? 0 : (1 << 11); /* 1 << 128 */
	const unsigned int *R = st->R, *R5 = st->R5;
	unsigned long t0,t1,t2,t3,t4,t5,t6,t7;
	unsigned long h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	unsigned long h5 = st->h[5], h6 = st->h[6], h7 = st->h[7], h8 = st->h[8], h9 = st->h[9];
	unsigned long d0,d1,d2,d3,d4,d5,d6,d7,d8,d9;
	unsigned long c;

	while (bytes >= poly1305_block_size) {
		/* h += m[i] */
		t0 = U8TO16(&m[ 0]); h0 += ( t0                    ) & 0x1fff;
		t1 = U8TO16(&m[ 2]); h1 += ((t0 >> 13) | (t1 <<  3)) & 0x1fff;
		t2 = U8TO16(&m[ 4]); h2 += ((t1 >> 10) | (t2 <<  6)) & 0x1fff;
		t3 = U8TO16(&m[ 6]); h3 += ((t2 >>  7) | (t3 <<  9)) & 0x1fff;
		t4 = U8TO16(&m[ 8]); h4 += ((t3 >>  4) | (t4 << 12)) & 0x1fff;
		                     h5 += ((t4 >>  1)             ) & 0x1fff;
		t5 = U8TO16(&m[10]); h6 += ((t4 >> 14) | (t5 <<  2)) & 0x1fff;
		t6 = U8TO16(&m[12]); h7 += ((t5 >> 11) | (t6 <<  5)) & 0x1fff;
		t7 = U8TO16(&m[14]); h8 += ((t6 >>  8) | (t7 <<  8)) & 0x1fff;
		                     h9 += (((t7 >>  5) & 0x7ff)) | hibit;

		/* h *= r, (partial) h %% p; unrolled, carry after 5 products */
		/* d0 */
		d0 = 0;
		d0 += h0 * R[0];
		d0 += h1 * R5[9];
		d0 += h2 * R5[8];
		d0 += h3 * R5[7];
		d0 += h4 * R5[6];
		c = d0 >> 13; d0 &= 0x1fff;
		d0 += h5 * R5[5];
		d0 += h6 * R5[4];
		d0 += h7 * R5[3];
		d0 += h8 * R5[2];
		d0 += h9 * R5[1];
		c += d0 >> 13; d0 &= 0x1fff;
		/* d1 */
		d1 = c;
		d1 += h0 * R[1];
		d1 += h1 * R[0];
		d1 += h2 * R5[9];
		d1 += h3 * R5[8];
		d1 += h4 * R5[7];
		c = d1 >> 13; d1 &= 0x1fff;
		d1 += h5 * R5[6];
		d1 += h6 * R5[5];
		d1 += h7 * R5[4];
		d1 += h8 * R5[3];
		d1 += h9 * R5[2];
		c += d1 >> 13; d1 &= 0x1fff;
		/* d2 */
		d2 = c;
		d2 += h0 * R[2];
		d2 += h1 * R[1];
		d2 += h2 * R[0];
		d2 += h3 * R5[9];
		d2 += h4 * R5[8];
		c = d2 >> 13; d2 &= 0x1fff;
		d2 += h5 * R5[7];
		d2 += h6 * R5[6];
		d2 += h7 * R5[5];
		d2 += h8 * R5[4];
		d2 += h9 * R5[3];
		c += d2 >> 13; d2 &= 0x1fff;
		/* d3 */
		d3 = c;
		d3 += h0 * R[3];
		d3 += h1 * R[2];
		d3 += h2 * R[1];
		d3 += h3 * R[0];
		d3 += h4 * R5[9];
		c = d3 >> 13; d3 &= 0x1fff;
		d3 += h5 * R5[8];
		d3 += h6 * R5[7];
		d3 += h7 * R5[6];
		d3 += h8 * R5[5];
		d3 += h9 * R5[4];
		c += d3 >> 13; d3 &= 0x1fff;
		/* d4 */
		d4 = c;
		d4 += h0 * R[4];
		d4 += h1 * R[3];
		d4 += h2 * R[2];
		d4 += h3 * R[1];
		d4 += h4 * R[0];
		c = d4 >> 13; d4 &= 0x1fff;
		d4 += h5 * R5[9];
		d4 += h6 * R5[8];
		d4 += h7 * R5[7];
		d4 += h8 * R5[6];
		d4 += h9 * R5[5];
		c += d4 >> 13; d4 &= 0x1fff;
		/* d5 */
		d5 = c;
		d5 += h0 * R[5];
		d5 += h1 * R[4];
		d5 += h2 * R[3];
		d5 += h3 * R[2];
		d5 += h4 * R[1];
		c = d5 >> 13; d5 &= 0x1fff;
		d5 += h5 * R[0];
		d5 += h6 * R5[9];
		d5 += h7 * R5[8];
		d5 += h8 * R5[7];
		d5 += h9 * R5[6];
		c += d5 >> 13; d5 &= 0x1fff;
		/* d6 */
		d6 = c;
		d6 += h0 * R[6];
		d6 += h1 * R[5];
		d6 += h2 * R[4];
		d6 += h3 * R[3];
		d6 += h4 * R[2];
		c = d6 >> 13; d6 &= 0x1fff;
		d6 += h5 * R[1];
		d6 += h6 * R[0];
		d6 += h7 * R5[9];
		d6 += h8 * R5[8];
		d6 += h9 * R5[7];
		c += d6 >> 13; d6 &= 0x1fff;
		/* d7 */
		d7 = c;
		d7 += h0 * R[7];
		d7 += h1 * R[6];
		d7 += h2 * R[5];
		d7 += h3 * R[4];
		d7 += h4 * R[3];
		c = d7 >> 13; d7 &= 0x1fff;
		d7 += h5 * R[2];
		d7 += h6 * R[1];
		d7 += h7 * R[0];
		d7 += h8 * R5[9];
		d7 += h9 * R5[8];
		c += d7 >> 13; d7 &= 0x1fff;
		/* d8 */
		d8 = c;
		d8 += h0 * R[8];
		d8 += h1 * R[7];
		d8 += h2 * R[6];
		d8 += h3 * R[5];
		d8 += h4 * R[4];
		c = d8 >> 13; d8 &= 0x1fff;
		d8 += h5 * R[3];
		d8 += h6 * R[2];
		d8 += h7 * R[1];
		d8 += h8 * R[0];
		d8 += h9 * R5[9];
		c += d8 >> 13; d8 &= 0x1fff;
		/* d9 */
		d9 = c;
		d9 += h0 * R[9];
		d9 += h1 * R[8];
		d9 += h2 * R[7];
		d9 += h3 * R[6];
		d9 += h4 * R[5];
		c = d9 >> 13; d9 &= 0x1fff;
		d9 += h5 * R[4];
		d9 += h6 * R[3];
		d9 += h7 * R[2];
		d9 += h8 * R[1];
		d9 += h9 * R[0];
		c += d9 >> 13; d9 &= 0x1fff;
		c = ((c << 2) + c); /* c *= 5 */
		c += d0;
		d0 = c & 0x1fff;
		c = (c >> 13);
		d1 += c;

		h0 = d0; h1 = d1; h2 = d2; h3 = d3; h4 = d4;
		h5 = d5; h6 = d6; h7 = d7; h8 = d8; h9 = d9;

		m += poly1305_block_size;
		bytes -= poly1305_block_size;
	}
	st->h[0] = (unsigned short)h0; st->h[1] = (unsigned short)h1;
	st->h[2] = (unsigned short)h2; st->h[3] = (unsigned short)h3;
	st->h[4] = (unsigned short)h4; st->h[5] = (unsigned short)h5;
	st->h[6] = (unsigned short)h6; st->h[7] = (unsigned short)h7;
	st->h[8] = (unsigned short)h8; st->h[9] = (unsigned short)h9;
}

POLY1305_NOINLINE void
poly1305_finish(poly1305_context *ctx, unsigned char mac[16]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	unsigned short c;
	unsigned short g[10];
	unsigned short mask;
	unsigned long f;
	size_t i;

	/* process the remaining block */
	if (st->leftover) {
		size_t i = st->leftover;
		st->buffer[i++] = 1;
		for (; i < poly1305_block_size; i++)
			st->buffer[i] = 0;
		st->final = 1;
		poly1305_blocks(st, st->buffer, poly1305_block_size);
	}

	/* fully carry h */
	c = st->h[1] >> 13;
	st->h[1] &= 0x1fff;
	for (i = 2; i < 10; i++) {
		st->h[i] += c;
		c = st->h[i] >> 13;
		st->h[i] &= 0x1fff;
	}
	st->h[0] += (c * 5);
	c = st->h[0] >> 13;
	st->h[0] &= 0x1fff;
	st->h[1] += c;
	c = st->h[1] >> 13;
	st->h[1] &= 0x1fff;
	st->h[2] += c;

	/* compute h + -p */
	g[0] = st->h[0] + 5;
	c = g[0] >> 13;
	g[0] &= 0x1fff;
	for (i = 1; i < 10; i++) {
		g[i] = st->h[i] + c;
		c = g[i] >> 13;
		g[i] &= 0x1fff;
	}

	/* select h if h < p, or h + -p if h >= p */
	mask = (c ^ 1) - 1;
	for (i = 0; i < 10; i++)
		g[i] &= mask;
	mask = ~mask;
	for (i = 0; i < 10; i++)
		st->h[i] = (st->h[i] & mask) | g[i];

	/* h = h % (2^128) */
	st->h[0] = ((st->h[0]      ) | (st->h[1] << 13)                   ) & 0xffff;
	st->h[1] = ((st->h[1] >>  3) | (st->h[2] << 10)                   ) & 0xffff;
	st->h[2] = ((st->h[2] >>  6) | (st->h[3] <<  7)                   ) & 0xffff;
	st->h[3] = ((st->h[3] >>  9) | (st->h[4] <<  4)                   ) & 0xffff;
	st->h[4] = ((st->h[4] >> 12) | (st->h[5] <<  1) | (st->h[6] << 14)) & 0xffff;
	st->h[5] = ((st->h[6] >>  2) | (st->h[7] << 11)                   ) & 0xffff;
	st->h[6] = ((st->h[7] >>  5) | (st->h[8] <<  8)                   ) & 0xffff;
	st->h[7] = ((st->h[8] >>  8) | (st->h[9] <<  5)                   ) & 0xffff;

	/* mac = (h + pad) % (2^128) */
	f = (unsigned long)st->h[0] + st->pad[0];
	st->h[0] = (unsigned short)f;
	for (i = 1; i < 8; i++) {
		f = (unsigned long)st->h[i] + st->pad[i] + (f >> 16);
		st->h[i] = (unsigned short)f;
	}

	for (i = 0; i < 8; i++)
		U16TO8(mac + (i * 2), st->h[i]);

	/* zero out the state */
	for (i = 0; i < 10; i++)
		st->h[i] = 0;
	for (i = 0; i < 10; i++) {
		st->r[i] = 0;
		st->R[i] = 0;
		st->R5[i] = 0;
	}
	for (i = 0; i < 8; i++)
		st->pad[i] = 0;
}
