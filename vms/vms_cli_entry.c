/* Upstream's cli-main.c, compiled as cli_main() instead of main(): the way upstream builds its multi-binary (DROPBEAR_MULTI with
 * DBMULTI_dbclient), so no upstream file is edited and the VMS entry point (vms_cli_main.c) can build the argument vector from the
 * DCL command line and call it. Nothing else in the client is built with DROPBEAR_MULTI. */
#define DROPBEAR_MULTI 1
#define DBMULTI_dbclient 1
#include "../src/cli-main.c"
