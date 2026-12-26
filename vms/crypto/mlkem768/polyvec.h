#ifndef k768_POLYVEC_H
#define k768_POLYVEC_H
#include "params.h"
#include "poly.h"
#include "vms_types.h"

typedef struct {
    poly vec[KYBER_K];
} polyvec;

void k768_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);
void k768_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);

void k768_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);
void k768_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);

void k768_polyvec_ntt(polyvec *r);
void k768_polyvec_invntt_tomont(polyvec *r);

void k768_polyvec_basemul_acc_mont(poly *r, const polyvec *a, const polyvec *b);

void k768_polyvec_reduce(polyvec *r);

void k768_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);

#endif
