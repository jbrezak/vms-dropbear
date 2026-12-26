/* Test of vms_rmsfile.c.
 *   (no arguments)      self test: writes files, checks their format and reads them back
 *   put SOURCE TARGET   store the bytes of SOURCE (read as sent) as a new TARGET
 *   size FILE           how FILE would be sent */
#include "vms_rmsfile.h"
#include <rms.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int SYS$OPEN(), SYS$CLOSE();
static int fails;
static void check(const char *what, int ok) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails++; }

static void roundtrip(const char *label, const unsigned char *data, unsigned long size, unsigned int step, int want_text)
{
    static unsigned char back[70000];
    struct vms_rf *f;
    struct FAB fab;
    unsigned long n, got = 0, rsize = 0;
    char what[120];
    int r, ok = 1;
    f = vms_rf_create("RMSTEST.TMP", size);
    for (n = 0; f && n < size; n += step)
        if (vms_rf_write(f, data + n, size - n < step ? (unsigned int)(size - n) : step)) ok = 0;
    if (!f || vms_rf_close(f, 1)) ok = 0;
    sprintf(what, "%s: written", label); check(what, ok);
    if (!ok) { printf("     %s\n", vms_rf_error()); return; }
    fab = cc$rms_fab; fab.fab$l_fna = "RMSTEST.TMP"; fab.fab$b_fns = 11;
    ok = (SYS$OPEN(&fab) & 1) && fab.fab$b_rfm == (want_text ? FAB$C_STMLF : FAB$C_FIX);
    SYS$CLOSE(&fab);
    sprintf(what, "%s: record format %s", label, want_text ? "STREAM_LF" : "FIXED"); check(what, ok);
    f = vms_rf_open("RMSTEST.TMP", &rsize);
    sprintf(what, "%s: size %lu (%lu)", label, rsize, size); check(what, f && rsize == size);
    while (f && (r = vms_rf_read(f, back + got, 1000)) > 0) got += r;
    sprintf(what, "%s: bytes identical", label); check(what, got == size && !memcmp(back, data, size));
    if (f) vms_rf_close(f, 0);
    remove("RMSTEST.TMP;");
}

/* a mapped name is one RMS accepts */
static void roundtrip_named(void)
{
    char spec[80];
    unsigned long size = 0;
    struct vms_rf *f;
    int ok;
    vms_rf_name(".rmstest.tmp", 0, spec);
    f = vms_rf_create(spec, 3);
    ok = f && !vms_rf_write(f, "ab\n", 3) && !vms_rf_close(f, 1);
    f = vms_rf_open(spec, &size);
    check("$RMSTEST.TMP written and read", ok && f && size == 3);
    if (f) vms_rf_close(f, 0);
    remove("$RMSTEST.TMP;");
}

/* want = NULL: the name must be refused */
static void name(const char *in, int is_dir, const char *want)
{
    char out[80], what[240];
    int r = vms_rf_name(in, is_dir, out);
    sprintf(what, "%s %.60s -> %.80s", is_dir ? "directory" : "name", in, r ? "refused" : out);
    check(what, want ? !r && !strcmp(out, want) : r == -1);
}

static void name_out(const char *in, const char *want)
{
    char out[80], what[200];
    vms_rf_name_out(in, out);
    sprintf(what, "sent %s -> %s", in, out);
    check(what, !strcmp(out, want));
}

int main(int argc, char **argv)
{
    static unsigned char data[66000], buf[4096];
    struct vms_rf *in, *out;
    unsigned long size, i;
    int r;
    if (argc == 4 && !strcmp(argv[1], "put")) {
        in = vms_rf_open(argv[2], &size);
        if (!in) { puts(vms_rf_error()); return 2; }
        out = vms_rf_create(argv[3], size);
        while ((r = vms_rf_read(in, buf, sizeof(buf))) > 0) if (vms_rf_write(out, buf, r)) break;
        vms_rf_close(in, 0);
        if (vms_rf_close(out, r == 0)) { puts(vms_rf_error()); return 2; }
        printf("%lu bytes\n", size);
        return 1;
    }
    if (argc == 3 && !strcmp(argv[1], "size")) {
        in = vms_rf_open(argv[2], &size);
        if (!in) { puts(vms_rf_error()); return 2; }
        printf("%lu bytes, %s\n", size, vms_rf_is_text(in) ? "text" : "binary");
        vms_rf_close(in, 0);
        return 1;
    }
    for (i = 0; i < sizeof(data); i++) data[i] = i % 40 == 39 ? '\n' : 'a' + i % 26;
    roundtrip("empty", data, 0, 100, 1);
    roundtrip("one byte", data, 1, 100, 1);
    roundtrip("text 100", data, 100, 7, 1);
    roundtrip("text 512", data, 512, 512, 1);
    roundtrip("text 4096", data, 4096, 4096, 1);
    roundtrip("text 4097", data, 4097, 1000, 1);
    roundtrip("text 8192", data, 8192, 8192, 1);
    roundtrip("text 66000", data, 66000, 3000, 1);
    for (i = 0; i < sizeof(data); i++) data[i] = (unsigned char)(i * 7 + i / 251);
    roundtrip("binary 1", data, 1, 1, 0);
    roundtrip("binary 513", data, 513, 100, 0);
    roundtrip("binary 8193", data, 8193, 5000, 0);
    roundtrip("binary 66000", data, 66000, 4096, 0);
    out = vms_rf_create("RMSTEST.TMP", 10);
    vms_rf_write(out, "short", 5);
    check("a short file is refused", vms_rf_close(out, 1) == -1);
    out = vms_rf_create("RMSTEST.TMP", 9000);
    vms_rf_write(out, data, 5000);
    check("an abandoned file is deleted", vms_rf_close(out, 0) == 0 && !vms_rf_open("RMSTEST.TMP", &size));
    check("a missing file gives a message", !vms_rf_open("NOSUCH.FILE", &size) && strstr(vms_rf_error(), "NOSUCH.FILE"));
    name("readme.txt", 0, "readme.txt");
    name("Makefile", 0, "Makefile.");
    name("x.", 0, "x.");
    name(".profile", 0, "$profile.");
    name(".foo.txt", 0, "$foo.txt");
    name(".plain.txt.Qld2y3Ehai", 0, "$plain$txt.Qld2y3Ehai");
    name("..x.abc", 0, "$$x.abc");
    name(".git", 1, "$git");
    name("src", 1, "src");
    name(".foo.d", 1, 0);
    name("a.b", 1, 0);
    name("a.tar.gz", 0, 0);
    name("my file.c", 0, 0);
    name(".my file", 0, 0);
    name("._resource", 0, 0);
    name("..", 0, 0);
    name(".", 0, 0);
    name("", 0, 0);
    name("abcdefghijklmnopqrstuvwxyz0123456789abc", 0, "abcdefghijklmnopqrstuvwxyz0123456789abc.");
    name("abcdefghijklmnopqrstuvwxyz0123456789abcd", 0, 0);
    name("x.abcdefghijklmnopqrstuvwxyz0123456789abcd", 0, 0);
    name_out("README.TXT;3", "readme.txt");
    name_out("MAKEFILE.;1", "makefile");
    name_out("$PROFILE.;1", ".profile");
    name_out("$FOO.TXT", ".foo.txt");
    roundtrip_named();
    printf("%s\n", fails ? "RMSFILE VAX FAIL" : "RMSFILE VAX PASS");
    return fails ? 2 : 1;
}
