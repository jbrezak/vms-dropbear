#ifndef VMS_CRYPTO_RANDOM_H_
#define VMS_CRYPTO_RANDOM_H_
#include <stddef.h>
void vms_crypto_set_random(int (*callback)(unsigned char *, size_t, void *),
                           void *context);
#endif
