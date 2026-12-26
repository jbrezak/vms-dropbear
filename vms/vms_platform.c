/* Platform stubs for the Dropbear core on VAX (VMS spike), step E1.
 * These exist so the core links; the real VMS behaviour arrives in  later steps. */

#include <errno.h>

/* Dropbear's non-multiuser build refuses to run unless getgroups() fails with ENOSYS
 * (a guard against exposing a multiuser system). VMS has no Unix groups and the
 * session is not started under a Unix account, so that is the truthful answer. */
int getgroups(int n, int *list)
{
    (void)n; (void)list;
    errno = ENOSYS;
    return -1;
}

/* Host keys are provisioned with sshkeygen, never generated on a connection. */
int signkey_generate(int type, int bits, const char *filename, int skip_exist)
{
    (void)type; (void)bits; (void)filename; (void)skip_exist;
    return -1;   /* DROPBEAR_FAILURE */
}
