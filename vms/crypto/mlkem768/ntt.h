#ifndef k768_NTT_H
#define k768_NTT_H
#include "params.h"
#include "vms_types.h"

extern const int16_t k768_zetas[128];

void k768_ntt(int16_t r[256]);

void k768_invntt(int16_t r[256]);

void k768_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);

#endif
