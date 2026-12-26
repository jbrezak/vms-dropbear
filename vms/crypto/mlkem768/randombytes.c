/* The application must provide a cryptographically secure byte generator.
 * PQClean's randombytes API has no failure return, so fail closed by aborting.
 */
#include "randombytes.h"
#include <stdlib.h>

static int (*random_callback)(unsigned char *, size_t, void *);
static void *random_context;

void vms_crypto_set_random(int (*callback)(unsigned char *, size_t, void *),
                           void *context)
{
    random_callback = callback;
    random_context = context;
}

void randombytes(uint8_t *out, size_t len)
{
    if (!random_callback || random_callback(out, len, random_context) != 0)
        abort();
}
