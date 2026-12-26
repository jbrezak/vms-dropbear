/* SSH_SCP.EXE: the server's end of an scp transfer (vms/doc/scp.md 3). DCL runs it in the user's own session:
 *     MCR SSH_SCP input-mailbox output-mailbox -t|-f [-r] [-p] [-d] path
 * It speaks the scp (rcp) protocol over the mailboxes. */
#include "vms_rmsfile.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <rms.h>
#include <descrip.h>
#include <iodef.h>
#include <lib$routines.h>

extern int SYS$ASSIGN(), SYS$QIOW(), SYS$PARSE(), SYS$SEARCH();

#define MSG 4096
#define SPEC 256
#define DEPTH 16                       /* directories inside each other; ODS-2 itself stops at 8 */
typedef struct { unsigned short status, count; unsigned long info; } mbx_iosb;

static unsigned short in_chan, out_chan;
static unsigned char ibuf[MSG];
static unsigned int ilen, ioff;
static int errors;

/* ---- the mailboxes ---- */

static int open_mailbox(const char *name, unsigned short *chan)
{
    struct dsc$descriptor_s d;
    int s;
    d.dsc$w_length = (unsigned short)strlen(name); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *)name;
    s = SYS$ASSIGN(&d, chan, 0, 0);
    if (!(s & 1)) fprintf(stderr, "scp: cannot open %s (status %%X%08X)\n", name, s);
    return s & 1;
}

/* At least one byte and at most len from the client; 0 at the end of its input. */
static unsigned int get_some(void *buf, unsigned int len)
{
    mbx_iosb iosb;
    unsigned int n;
    int s;
    while (ioff == ilen) {
        s = SYS$QIOW(0, in_chan, IO$_READVBLK, &iosb, 0, 0, ibuf, MSG, 0, 0, 0, 0);
        if (!(s & 1) || !(iosb.status & 1)) return 0;
        ilen = iosb.count; ioff = 0;
    }
    n = ilen - ioff;
    if (n > len) n = len;
    memcpy(buf, ibuf + ioff, n);
    ioff += n;
    return n;
}

static void put(const void *buf, unsigned int len)
{
    const unsigned char *p = buf;
    mbx_iosb iosb;
    unsigned int n;
    int s;
    while (len) {
        n = len > MSG ? MSG : len;
        s = SYS$QIOW(0, out_chan, IO$_WRITEVBLK, &iosb, 0, 0, p, n, 0, 0, 0, 0);
        if (!(s & 1) || !(iosb.status & 1)) exit(EXIT_FAILURE);
        p += n; len -= n;
    }
}

static void ok(void) { put("", 1); }

/* an error the client prints; the transfer of that file is off */
static void complain(const char *what)
{
    char line[400];
    sprintf(line, "\001scp: %.380s\n", what);
    put(line, strlen(line));
    errors++;
}

/* a line up to the newline, which is not kept; 0 at the end of the input */
static int get_line(char *line, unsigned int cap)
{
    unsigned int n = 0;
    char c;
    for (;;) {
        if (!get_some(&c, 1)) return 0;
        if (c == '\n') break;
        if (n + 1 < cap) line[n++] = c;
    }
    line[n] = 0;
    return 1;
}

/* the client's answer to what was sent: 1 to go on */
static int answered(void)
{
    char c, line[400];
    if (!get_some(&c, 1)) return 0;
    if (!c) return 1;
    get_line(line, sizeof(line));
    errors++;
    return 0;
}

/* ---- names ---- */

static int vms_style(const char *p) { return strpbrk(p, "[]<>:;") != NULL; }

/* "DEV:[DIR]" of SYS$LOGIN */
static int home_dir(char *out)
{
    struct FAB fab = cc$rms_fab;
    struct NAM nam = cc$rms_nam;
    char es[SPEC];
    fab.fab$l_fna = "SYS$LOGIN:X."; fab.fab$b_fns = 12; fab.fab$l_nam = &nam;
    nam.nam$l_esa = es; nam.nam$b_ess = SPEC - 1;
    if (!(SYS$PARSE(&fab) & 1)) return 0;
    sprintf(out, "%.*s%.*s", (int)nam.nam$b_dev, nam.nam$l_dev, (int)nam.nam$b_dir, nam.nam$l_dir);
    return 1;
}

static int directory_exists(const char *dir)
{
    struct FAB fab = cc$rms_fab;
    struct NAM nam = cc$rms_nam;
    char es[SPEC], spec[SPEC + 4];
    sprintf(spec, "%sX.", dir);
    fab.fab$l_fna = spec; fab.fab$b_fns = (unsigned char)strlen(spec); fab.fab$l_nam = &nam;
    nam.nam$l_esa = es; nam.nam$b_ess = SPEC - 1;
    return SYS$PARSE(&fab) & 1;
}

/* dir "DEV:[A]" and a subdirectory NAME -> "DEV:[A.NAME]" */
static int descend(char *dir, const char *name)
{
    size_t n = strlen(dir);
    if (!n || (dir[n - 1] != ']' && dir[n - 1] != '>') || n + strlen(name) + 2 >= SPEC) return 0;
    if (n >= 8 && !strncmp(dir + n - 8, "[000000]", 8)) sprintf(dir + n - 7, "%s]", name);
    else sprintf(dir + n - 1, ".%s]", name);
    return 1;
}

static int make_directory(const char *dir)
{
    /* VMS gives a new directory no delete access at all. Here the owner and the system get it, so that what scp made can be deleted like
     * any file; group and world are as VMS sets them. (A mask bit that is set in `value` denies; only the bits in `enable` are taken.) */
    unsigned short enable = 0x0088, value = 0;
    struct dsc$descriptor_s d;
    if (directory_exists(dir)) return 1;
    d.dsc$w_length = (unsigned short)strlen(dir); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *)dir;
    return lib$create_dir(&d, 0, &enable, &value) & 1;
}

/* A VMS specification "DEV:[A]B" (or "[.A]B") that names an existing directory, or could: "DEV:[A.B]". 0 if it cannot. */
static int as_directory(const char *spec, char *dir)
{
    char name[80];
    const char *p = spec + strlen(spec);
    while (p > spec && p[-1] != ']' && p[-1] != '>') p--;
    if (p == spec || !*p || (size_t)(p - spec) >= SPEC) return 0;
    memcpy(dir, spec, p - spec); dir[p - spec] = 0;
    if (strchr(p, '.') && strcmp(strchr(p, '.'), ".")) return 0;
    {
        char base[SPEC];
        strncpy(base, p, SPEC - 1); base[SPEC - 1] = 0;
        if (strchr(base, '.')) *strchr(base, '.') = 0;
        if (vms_rf_name(base, 1, name)) return 0;
    }
    return descend(dir, name);
}

/* A path from the client, relative to the login directory: *dir gets the directory and *leaf the last component ("" if the path is only
 * directories: ".", "~", "a/b/"). -1 with a message. */
static int unix_path(const char *path, char *dir, char *leaf, const char **why)
{
    char comp[SPEC], name[80];
    const char *p = path, *e;
    size_t n;
    *why = "not a path this system can use";
    leaf[0] = 0;
    if (!home_dir(dir)) { *why = "no login directory"; return -1; }
    if (*p == '/') { *why = "absolute paths are not supported: give a path from the login directory, or a VMS file specification"; return -1; }
    if (p[0] == '~' && (!p[1] || p[1] == '/')) p += p[1] ? 2 : 1;
    while (*p) {
        e = strchr(p, '/');
        n = e ? (size_t)(e - p) : strlen(p);
        if (n >= sizeof(comp)) return -1;
        memcpy(comp, p, n); comp[n] = 0;
        p += n + (e ? 1 : 0);
        if (!n || !strcmp(comp, ".")) continue;
        if (!strcmp(comp, "..")) { *why = "\"..\" is not supported"; return -1; }
        if (!e) { strcpy(leaf, comp); break; }
        if (vms_rf_name(comp, 1, name) || !descend(dir, name)) { *why = vms_rf_error(); return -1; }
    }
    return 0;
}

/* ---- receiving (scp -t) ---- */

static void receive_file(const char *spec, unsigned long size)
{
    static unsigned char buf[MSG];
    struct vms_rf *f = vms_rf_create(spec, size);
    unsigned long left = size;
    unsigned int n;
    int bad = !f;
    char why[320];
    why[0] = 0;
    if (bad) strcpy(why, vms_rf_error());
    ok();                                                   /* send it */
    while (left) {
        n = get_some(buf, left < sizeof(buf) ? (unsigned int)left : sizeof(buf));
        if (!n) { if (f) vms_rf_close(f, 0); exit(EXIT_FAILURE); }
        left -= n;
        if (!bad && vms_rf_write(f, buf, n)) { bad = 1; strcpy(why, vms_rf_error()); }   /* the rest is still read */
    }
    if (!answered()) { if (f) vms_rf_close(f, 0); return; }
    if (f && vms_rf_close(f, !bad) && !bad) { bad = 1; strcpy(why, vms_rf_error()); }
    if (bad) complain(why); else ok();
}

static void sink(const char *path, int must_be_directory, int recursive)
{
    static char stack[DEPTH][SPEC];                         /* the directory of each level of a tree */
    char leaf[SPEC], fixed[SPEC], newdir[SPEC], spec[2 * SPEC], line[600], name[80], *p, *end;
    char *dir = stack[0];
    const char *why;
    unsigned long size;
    size_t n = strlen(path);
    int depth = 0;
    dir[0] = 0;
    fixed[0] = 0;                                           /* the target file, when the path names one */
    newdir[0] = 0;                                          /* and the directory it becomes if a tree is sent */
    if (n >= SPEC) { complain("path too long"); return; }
    if (vms_style(path)) {
        if (n && strchr("]>:", path[n - 1])) {
            if (recursive && !directory_exists(path)) strcpy(newdir, path);
            else strcpy(dir, path);
        } else if (as_directory(path, newdir) && directory_exists(newdir)) {
            strcpy(dir, newdir); newdir[0] = 0;
        } else strcpy(fixed, path);
    } else {
        if (unix_path(path, dir, leaf, &why)) { complain(why); return; }
        if (leaf[0]) {
            char sub[SPEC];
            strcpy(sub, dir);
            if (!vms_rf_name(leaf, 1, name) && descend(sub, name)) strcpy(newdir, sub);
            if (newdir[0] && directory_exists(newdir)) { strcpy(dir, newdir); newdir[0] = 0; }
            else if (vms_rf_name(leaf, 0, name)) {
                if (!recursive || !newdir[0]) { complain(vms_rf_error()); return; }
            } else sprintf(fixed, "%s%s", dir, name);
        }
    }
    if (must_be_directory && (fixed[0] || newdir[0])) { complain("the target is not a directory"); return; }
    if (dir[0] && !directory_exists(dir)) { complain("no such directory"); return; }
    ok();
    while (get_line(line, sizeof(line))) {
        dir = stack[depth];
        if (line[0] == 'E') {
            ok();
            if (!depth) return;
            depth--;
            continue;
        }
        if (line[0] == 'T') { ok(); continue; }             /* times (-p) are not set */
        if (line[0] == 1 || line[0] == 2) { errors++; if (line[0] == 2) return; continue; }
        if (line[0] != 'C' && line[0] != 'D') { complain("protocol error"); return; }
        p = line + 1;
        while (*p >= '0' && *p <= '7') p++;                 /* the mode is not used: files get the default protection */
        if (*p++ != ' ' || !isdigit((unsigned char)*p)) { complain("protocol error"); return; }
        size = strtoul(p, &end, 10);
        if (*end++ != ' ' || !*end || strchr(end, '/')) { complain("protocol error"); return; }
        if (line[0] == 'D') {                               /* a client skips the directory if this is refused */
            char *below;
            if (!recursive) { complain("received a directory without -r"); return; }
            if (depth + 1 >= DEPTH) { complain("directories nested too deeply"); continue; }
            below = stack[depth + 1];
            if (!depth && newdir[0]) strcpy(below, newdir); /* the target does not exist: it is this directory */
            else {
                if (!dir[0] || (!depth && fixed[0])) { complain("the target cannot be a directory"); continue; }
                if (vms_rf_name(end, 1, name)) { complain(vms_rf_error()); continue; }
                strcpy(below, dir);
                if (!descend(below, name)) { complain("path too long"); continue; }
            }
            if (!make_directory(below)) { sprintf(line, "cannot create the directory %.200s", below); complain(line); continue; }
            depth++;
            ok();
            continue;
        }
        if (!depth && fixed[0]) strcpy(spec, fixed);
        else {
            if (!dir[0]) { complain("no such directory"); continue; }
            if (vms_rf_name(end, 0, name)) { complain(vms_rf_error()); continue; }
            sprintf(spec, "%s%s", dir, name);
        }
        if (strlen(spec) >= SPEC) { complain("path too long"); continue; }
        receive_file(spec, size);
    }
}

/* ---- sending (scp -f) ---- */

static void send_file(const char *spec, const char *sent)
{
    static unsigned char buf[MSG];
    char line[SPEC + 40];
    struct vms_rf *f;
    unsigned long size, left;
    unsigned int want, got;
    int r, bad = 0;
    f = vms_rf_open(spec, &size);
    if (!f) { complain(vms_rf_error()); return; }
    sprintf(line, "C0644 %lu %.200s\n", size, sent);
    put(line, strlen(line));
    if (!answered()) { vms_rf_close(f, 0); return; }
    for (left = size; left; left -= want) {
        want = left < sizeof(buf) ? (unsigned int)left : sizeof(buf);
        got = 0;
        while (!bad && got < want && (r = vms_rf_read(f, buf + got, want - got)) > 0) got += r;
        if (got < want) { bad = 1; memset(buf + got, 0, want - got); }   /* the announced size is sent whatever happens */
        put(buf, want);
    }
    if (bad) complain(vms_rf_error()); else ok();
    vms_rf_close(f, 0);
    answered();
}

/* "*" and "?" as a Unix shell has them, without regard to case; a leading dot must be asked for */
static int glob(const char *pattern, const char *name)
{
    if (!*pattern) return !*name;
    if (*pattern == '*') return glob(pattern + 1, name) || (*name && glob(pattern, name + 1));
    if (!*name) return 0;
    if (*pattern != '?' && tolower((unsigned char)*pattern) != tolower((unsigned char)*name)) return 0;
    return glob(pattern + 1, name + 1);
}

static void send_tree(const char *dir, const char *sent, int depth);

/* What `search` (a directory and an RMS pattern) finds, newest versions: those matching `pattern` (NULL: all), in upper case if
 * `upper`, directories only with `recursive`. Returns how many matched. */
static int send_found(const char *search, const char *pattern, int upper, int recursive, int depth)
{
    struct FAB fab = cc$rms_fab;
    struct NAM nam = cc$rms_nam;
    char es[SPEC], rs[SPEC], found[SPEC], entry[100], sent[100], dir[SPEC], *p;
    int matched = 0, is_dir;
    fab.fab$l_fna = (char *)search; fab.fab$b_fns = (unsigned char)strlen(search); fab.fab$l_nam = &nam;
    nam.nam$l_esa = es; nam.nam$b_ess = SPEC - 1;
    nam.nam$l_rsa = rs; nam.nam$b_rss = SPEC - 1;
    if (!(SYS$PARSE(&fab) & 1)) { complain("no such directory"); return 1; }
    while (SYS$SEARCH(&fab) & 1) {
        if (nam.nam$b_name + nam.nam$b_type + nam.nam$b_ver >= (int)sizeof(entry)) continue;
        sprintf(found, "%.*s", (int)nam.nam$b_rsl, rs);                   /* the whole specification, with version */
        sprintf(entry, "%.*s%.*s", (int)nam.nam$b_name, nam.nam$l_name, (int)nam.nam$b_type, nam.nam$l_type);
        is_dir = 0;
        if (nam.nam$b_type == 4 && !strncmp(nam.nam$l_type, ".DIR", 4)) {
            sprintf(dir, "%.*s%.*s", (int)nam.nam$b_dev, nam.nam$l_dev, (int)nam.nam$b_dir, nam.nam$l_dir);
            entry[nam.nam$b_name] = 0;
            is_dir = strcmp(entry, "000000") && descend(dir, entry) && directory_exists(dir);
            if (!is_dir) strcpy(entry + nam.nam$b_name, ".DIR");
        }
        vms_rf_name_out(entry, sent);
        if (pattern && ((sent[0] == '.' && pattern[0] != '.') || !glob(pattern, sent))) continue;
        if (upper) for (p = sent; *p; p++) *p = (char)toupper((unsigned char)*p);
        matched++;
        if (!is_dir) send_file(found, sent);
        else if (recursive) send_tree(dir, sent, depth + 1);
        else { sprintf(found, "%.90s: not a regular file", sent); complain(found); }
    }
    return matched;
}

static void send_tree(const char *dir, const char *sent, int depth)
{
    char line[160], search[SPEC + 8];
    if (depth >= DEPTH) { complain("directories nested too deeply"); return; }
    sprintf(line, "D0755 0 %.100s\n", sent);
    put(line, strlen(line));
    if (!answered()) return;
    sprintf(search, "%s*.*;", dir);
    send_found(search, NULL, 0, 1, depth);
    put("E\n", 2);
    answered();
}

/* the name a directory goes by: the last part of "DEV:[A.B]" */
static void directory_name(const char *dir, char *sent)
{
    const char *e = dir + strlen(dir) - 1, *p = e;
    char part[80];
    while (p > dir && !strchr(".[<", p[-1])) p--;
    sprintf(part, "%.*s", (int)(e - p), p);
    vms_rf_name_out(part, sent);
    if (!sent[0] || !strcmp(sent, "000000")) strcpy(sent, "root");
}

static void source(const char *path, int recursive)
{
    char dir[SPEC], sub[SPEC], leaf[SPEC], spec[2 * SPEC], name[80], sent[SPEC];
    const char *why, *p, *q;
    int upper = 0, lower = 0;
    size_t n = strlen(path);
    if (!answered()) return;
    if (n >= SPEC) { complain("path too long"); return; }
    if (vms_style(path)) {
        p = path + n;
        while (p > path && !strchr("]>:", p[-1])) p--;
        if (strpbrk(p, "*%")) {                              /* RMS's own wildcards; the newest version unless one is given */
            sprintf(spec, "%s%s%s", path, strchr(p, '.') ? "" : ".*", strchr(p, ';') ? "" : ";");
            if (!send_found(spec, NULL, 0, recursive, 0)) complain("no match");
            return;
        }
        if (!*p) strcpy(dir, path);
        else if (!(as_directory(path, dir) && directory_exists(dir))) dir[0] = 0;
        if (dir[0]) {
            if (!directory_exists(dir)) { complain("no such directory"); return; }
            if (!recursive) { complain("not a regular file"); return; }
            if (dir[strlen(dir) - 1] == ':') { complain("name the directory in brackets"); return; }
            directory_name(dir, sent);
            send_tree(dir, sent, 0);
            return;
        }
        vms_rf_name_out(p, sent);
        if (!sent[0]) { complain("no file name"); return; }
        send_file(path, sent);
        return;
    }
    if (unix_path(path, dir, leaf, &why)) { complain(why); return; }
    if (strpbrk(leaf, "*?")) {
        for (q = leaf; *q; q++) { if (isupper((unsigned char)*q)) upper = 1; if (islower((unsigned char)*q)) lower = 1; }
        sprintf(spec, "%s*.*;", dir);                        /* the client checks the names against its pattern, so answer in its case */
        if (!send_found(spec, leaf, upper && !lower, recursive, 0)) complain("no match");
        return;
    }
    if (!leaf[0]) {                                          /* "." or "directory/" */
        if (!recursive) { complain("not a regular file"); return; }
        if (!directory_exists(dir)) { complain("no such directory"); return; }
        directory_name(dir, sent);
        send_tree(dir, sent, 0);
        return;
    }
    strcpy(sub, dir);
    if (!vms_rf_name(leaf, 1, name) && descend(sub, name) && directory_exists(sub)) {
        if (recursive) send_tree(sub, leaf, 0);
        else complain("not a regular file");
        return;
    }
    if (vms_rf_name(leaf, 0, name)) { complain(vms_rf_error()); return; }
    sprintf(spec, "%s%s", dir, name);
    send_file(spec, leaf);                                   /* the name as asked for: the client checks that it matches */
}

int main(int argc, char **argv)
{
    int i, send = 0, receive = 0, must_be_directory = 0, recursive = 0;
    if (argc < 5) { fprintf(stderr, "scp: this program is run by the SSH server\n"); return EXIT_FAILURE; }
    if (!open_mailbox(argv[1], &in_chan) || !open_mailbox(argv[2], &out_chan)) return EXIT_FAILURE;
    for (i = 3; i < argc - 1; i++) {
        if (!strcmp(argv[i], "-t")) receive = 1;
        if (!strcmp(argv[i], "-f")) send = 1;
        if (!strcmp(argv[i], "-d")) must_be_directory = 1;
        if (!strcmp(argv[i], "-r")) recursive = 1;
    }
    if (receive) sink(argv[argc - 1], must_be_directory, recursive);
    else if (send) source(argv[argc - 1], recursive);
    else complain("nothing to do");
    {
        mbx_iosb iosb;
        SYS$QIOW(0, out_chan, IO$_WRITEOF, &iosb, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    return errors ? EXIT_FAILURE : EXIT_SUCCESS;
}
