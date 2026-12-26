/* File access for scp over RMS; see vms_rmsfile.h and vms/doc/scp.md. */
#include "vms_rmsfile.h"
#include <rms.h>
#include <descrip.h>
#include <rmsdef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

extern int SYS$OPEN(), SYS$CREATE(), SYS$CONNECT(), SYS$DISCONNECT(), SYS$CLOSE(), SYS$GET(), SYS$READ(), SYS$WRITE(), SYS$REWIND(), SYS$GETMSG();

#define SAMPLE 4096u                    /* how much of a new file decides between text and binary */
#define CHUNK 8192u                     /* block I/O transfer, a multiple of 512 */
#define MAXREC 32767u

struct vms_rf {
    struct FAB fab;
    struct RAB rab;
    char spec[256], result[256];
    struct NAM nam;
    char expanded[256];
    int writing, open, text, records, failed;
    int fortran;
    unsigned long size, done, vbn;
    unsigned char *buf;                 /* writing: bytes not yet written; reading: bytes not yet delivered */
    unsigned int len, off;
    unsigned char *rec;                 /* record input */
};

static char error_text[320];
const char *vms_rf_error(void) { return error_text; }

static void rms_error(const char *what, const char *spec, int status)
{
    char msg[200];
    unsigned short n = 0;
    struct dsc$descriptor_s d;
    d.dsc$w_length = sizeof(msg) - 1; d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = msg;
    if (!(SYS$GETMSG(status, &n, &d, 1, 0) & 1)) n = 0;
    msg[n] = 0;
    sprintf(error_text, "%.60s %.120s: %.130s", what, spec, msg);
}

static void free_rf(struct vms_rf *f)
{
    free(f->buf); free(f->rec); free(f);
}

static struct vms_rf *new_rf(const char *spec)
{
    struct vms_rf *f;
    if (strlen(spec) >= sizeof(f->spec)) { strcpy(error_text, "file name too long"); return NULL; }
    f = calloc(1, sizeof(*f));
    if (!f || !(f->buf = malloc(CHUNK))) { free(f); strcpy(error_text, "out of memory"); return NULL; }
    strcpy(f->spec, spec);
    f->fab = cc$rms_fab; f->rab = cc$rms_rab; f->nam = cc$rms_nam;
    f->fab.fab$l_fna = f->spec; f->fab.fab$b_fns = (unsigned char)strlen(f->spec);
    f->fab.fab$l_nam = &f->nam;
    f->nam.nam$l_esa = f->expanded; f->nam.nam$b_ess = 255;
    f->nam.nam$l_rsa = f->result; f->nam.nam$b_rss = 255;
    f->rab.rab$l_fab = &f->fab;
    f->vbn = 1;
    return f;
}

/* 1..39 of A-Z 0-9 $ - _ */
static int valid_part(const char *s, unsigned int n)
{
    unsigned int i;
    if (n == 0 || n > 39) return 0;
    for (i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '$' && s[i] != '-' && s[i] != '_') return 0;
    return 1;
}

/* ODS-2 has no empty name part: a leading "." is stored as "$", and so is every other dot of such a name but the last. "._name" (macOS
 * AppleDouble files) is not mapped. Nothing else is changed or cut: a name that is then not legal is refused. */
int vms_rf_name(const char *in, int is_dir, char *out)
{
    unsigned int n = (unsigned int)strlen(in), i, last = 0;
    const char *dot;
    int ok;
    if (n == 0 || n > 79) goto bad;
    strcpy(out, in);
    if (in[0] == '.' && n >= 2 && in[1] != '_' && strspn(in, ".") != n) {
        for (i = 1; i < n; i++) if (in[i] == '.') last = i;
        out[0] = '$';
        for (i = 1; i < n; i++) if (in[i] == '.' && i != last) out[i] = '$';
    }
    dot = strchr(out, '.');
    if (!dot) ok = valid_part(out, n);
    else ok = !is_dir && !strchr(dot + 1, '.') && valid_part(out, (unsigned int)(dot - out))
              && (!dot[1] || valid_part(dot + 1, (unsigned int)strlen(dot + 1)));
    if (!ok) goto bad;
    if (!dot && !is_dir) strcat(out, ".");
    return 0;
bad:
    sprintf(error_text, "%.120s: not a legal VMS name", in);
    return -1;
}

void vms_rf_name_out(const char *in, char *out)
{
    unsigned int n;
    for (n = 0; in[n] && in[n] != ';' && n < 79; n++) out[n] = (char)tolower((unsigned char)in[n]);
    if (n && out[n - 1] == '.') n--;                        /* no type */
    out[n] = 0;
    if (out[0] == '$') out[0] = '.';
}

struct vms_rf *vms_rf_create(const char *spec, unsigned long size)
{
    struct vms_rf *f = new_rf(spec);
    if (!f) return NULL;
    f->writing = 1;
    f->size = size;
    return f;
}

/* The format is chosen when the sample is complete, so the file is created then. */
static int create_now(struct vms_rf *f)
{
    int s;
    f->text = vms_text_classify(f->buf, f->len, f->len == f->size);
    f->fab.fab$b_org = FAB$C_SEQ;
    f->fab.fab$b_fac = FAB$M_BIO | FAB$M_PUT;
    f->fab.fab$b_shr = FAB$M_NIL;
    f->fab.fab$l_fop = FAB$M_TEF;
    f->fab.fab$l_alq = f->size / 512 + (f->size % 512 != 0);
    f->fab.fab$w_deq = 64;
    if (f->text) { f->fab.fab$b_rfm = FAB$C_STMLF; f->fab.fab$b_rat = FAB$M_CR; f->fab.fab$w_mrs = 0; }
    else { f->fab.fab$b_rfm = FAB$C_FIX; f->fab.fab$b_rat = 0; f->fab.fab$w_mrs = 512; }
    s = SYS$CREATE(&f->fab);
    if (!(s & 1)) { rms_error("cannot create", f->spec, s); return -1; }
    f->open = 1;
    s = SYS$CONNECT(&f->rab);
    if (!(s & 1)) { rms_error("cannot write", f->spec, s); return -1; }
    return 0;
}

static int put_block(struct vms_rf *f)
{
    int s;
    if (!f->len) return 0;
    f->rab.rab$l_bkt = f->vbn;
    f->rab.rab$l_rbf = (char *)f->buf;
    f->rab.rab$w_rsz = (unsigned short)f->len;               /* a short last block sets the exact end of file */
    s = SYS$WRITE(&f->rab);
    if (!(s & 1)) { rms_error("cannot write", f->spec, s); return -1; }
    f->vbn += f->len / 512;
    f->len = 0;
    return 0;
}

int vms_rf_write(struct vms_rf *f, const void *data, unsigned int len)
{
    const unsigned char *p = data;
    unsigned int n, limit;
    if (!f->writing || f->failed) return -1;
    if (len > f->size - f->done) { strcpy(error_text, "more data than announced"); f->failed = 1; return -1; }
    while (len) {
        limit = f->open ? CHUNK : SAMPLE;
        n = limit - f->len;
        if (n > len) n = len;
        memcpy(f->buf + f->len, p, n);
        f->len += n; f->done += n; p += n; len -= n;
        if (!f->open && (f->len == SAMPLE || f->done == f->size) && create_now(f)) { f->failed = 1; return -1; }
        if (f->len == CHUNK && put_block(f)) { f->failed = 1; return -1; }
    }
    return 0;
}

/* One record into f->buf as text. Returns 0 at end of file. */
static int get_record(struct vms_rf *f)
{
    unsigned char *r;
    unsigned int n, i = 0;
    int s;
    f->rab.rab$l_ubf = (char *)f->rec; f->rab.rab$w_usz = MAXREC;
    s = SYS$GET(&f->rab);
    if (s == RMS$_EOF) return 0;
    if (!(s & 1)) { rms_error("cannot read", f->spec, s); return -1; }
    r = f->rec; n = f->rab.rab$w_rsz;
    f->len = f->off = 0;
    if (f->fortran && n) {                                   /* FORTRAN carriage control is the first byte of the record */
        if (*r == '0') f->buf[i++] = '\n';
        else if (*r == '1') f->buf[i++] = '\f';
        r++; n--;
    }
    if (n > CHUNK * 4 - 2) n = CHUNK * 4 - 2;
    memcpy(f->buf + i, r, n);
    f->buf[i + n] = '\n';
    f->len = i + n + 1;
    return 1;
}

struct vms_rf *vms_rf_open(const char *spec, unsigned long *size)
{
    struct vms_rf *f = new_rf(spec);
    struct XABFHC fhc;
    unsigned long total = 0;
    int s, r;
    if (!f) return NULL;
    fhc = cc$rms_xabfhc;
    f->fab.fab$l_xab = (char *)&fhc;
    f->fab.fab$b_fac = FAB$M_BIO | FAB$M_GET;
    f->fab.fab$b_shr = FAB$M_SHRGET;                        /* no writers: the size must stay what was announced */
    s = SYS$OPEN(&f->fab);
    if (!(s & 1)) { rms_error("cannot open", f->spec, s); free_rf(f); return NULL; }
    f->open = 1;
    if (f->fab.fab$b_org != FAB$C_SEQ) { sprintf(error_text, "%.120s is not a sequential file", f->spec); goto fail; }
    f->records = (f->fab.fab$b_rfm == FAB$C_VAR || f->fab.fab$b_rfm == FAB$C_VFC) && (f->fab.fab$b_rat & (FAB$M_CR | FAB$M_FTN | FAB$M_PRN));
    f->fortran = f->records && (f->fab.fab$b_rat & FAB$M_FTN);
    if (f->records) {
        /* reopen for record access */
        SYS$CLOSE(&f->fab);
        f->open = 0;
        f->fab.fab$b_fac = FAB$M_GET;
        s = SYS$OPEN(&f->fab);
        if (!(s & 1)) { rms_error("cannot open", f->spec, s); free_rf(f); return NULL; }
        f->open = 1;
        free(f->buf);
        f->buf = malloc(CHUNK * 4);
        f->rec = malloc(MAXREC);
        if (!f->buf || !f->rec) { strcpy(error_text, "out of memory"); goto fail; }
        f->text = 1;
    } else {
        f->text = f->fab.fab$b_rfm == FAB$C_STMLF;
        total = fhc.xab$l_ebk ? (fhc.xab$l_ebk - 1) * 512 + fhc.xab$w_ffb : 0;
    }
    s = SYS$CONNECT(&f->rab);
    if (!(s & 1)) { rms_error("cannot read", f->spec, s); goto fail; }
    f->fab.fab$l_xab = 0;
    if (f->records) {                                       /* the size goes first: count, then start again */
        while ((r = get_record(f)) > 0) total += f->len;
        if (r < 0) goto fail;
        s = SYS$REWIND(&f->rab);
        if (!(s & 1)) { rms_error("cannot read", f->spec, s); goto fail; }
        f->len = f->off = 0;
    }
    f->size = total;
    *size = total;
    return f;
fail:
    SYS$CLOSE(&f->fab);
    free_rf(f);
    return NULL;
}

int vms_rf_read(struct vms_rf *f, void *out, unsigned int len)
{
    unsigned char *p = out;
    unsigned int n, got = 0;
    int s, r;
    if (f->writing || f->failed) return -1;
    while (got < len && f->done < f->size) {
        if (f->off == f->len) {
            if (f->records) {
                r = get_record(f);
                if (r < 0) { f->failed = 1; return -1; }
                if (!r) break;
            } else {
                f->rab.rab$l_bkt = f->vbn;
                f->rab.rab$l_ubf = (char *)f->buf;
                f->rab.rab$w_usz = CHUNK;
                s = SYS$READ(&f->rab);
                if (s == RMS$_EOF) break;
                if (!(s & 1)) { rms_error("cannot read", f->spec, s); f->failed = 1; return -1; }
                f->len = f->rab.rab$w_rsz; f->off = 0;
                f->vbn += CHUNK / 512;
                if (!f->len) break;
            }
        }
        n = f->len - f->off;
        if (n > len - got) n = len - got;
        if (n > f->size - f->done) n = f->size - f->done;
        memcpy(p + got, f->buf + f->off, n);
        got += n; f->off += n; f->done += n;
    }
    if (!got && f->done < f->size) { sprintf(error_text, "%.120s ended early", f->spec); f->failed = 1; return -1; }
    return (int)got;
}

int vms_rf_is_text(const struct vms_rf *f) { return f->text; }

int vms_rf_close(struct vms_rf *f, int keep)
{
    int s, result = 0;
    if (f->writing) {
        if (keep && (f->failed || f->done != f->size)) { if (!f->failed) strcpy(error_text, "fewer bytes than announced"); keep = 0; result = -1; }
        if (keep && !f->open && create_now(f)) { keep = 0; result = -1; }     /* an empty file */
        if (keep && put_block(f)) { keep = 0; result = -1; }
        if (f->open) {
            if (!keep) f->fab.fab$l_fop |= FAB$M_DLT;
            s = SYS$CLOSE(&f->fab);
            if (!(s & 1)) { rms_error("cannot close", f->spec, s); result = -1; }
        }
    } else if (f->open) SYS$CLOSE(&f->fab);
    free_rf(f);
    return result;
}
