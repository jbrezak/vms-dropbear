/* Supplemental VMS input for the ChaCha20 conditioner.
 * Based on the process scan in DECUS SSH/1 sshrsa_rpc.c. These values are
 * never treated as a replacement for the required external entropy seed.
 *
 * Acknowledgement: the DECUS SSH server for OpenVMS was developed by David
 * Jones at The Ohio State University, Copyright 1998,1999 The Ohio State
 * University (doc/licenses/DECUS-SSH1-OSU-copyright.txt).
 *
 * The system state collector below is adapted from OpenSSL's rand_vms.c,
 * Copyright 2001-2022 The OpenSSL Project Authors, Apache License 2.0
 * (doc/licenses/OpenSSL-Apache-2.0.txt); the changes are described at that function.
 */
#include "sshd_vms_entropy.h"

#ifdef __VMS
#include <jpidef.h>
#include <dvidef.h>
#include <syidef.h>
#include <ssdef.h>
#include <string.h>
#include "sha256_32.h"

extern int SYS$GETJPIW();
extern int SYS$GETTIM();
extern int SYS$GETDVIW(), SYS$GETSYIW(), SYS$GETRMI(), SYS$SYNCH(), LIB$GET_EF(), LIB$FREE_EF();

void sshd_vms_mix_entropy(unsigned char seed[44])
{
    struct jpi_item {
        unsigned short length, code;
        void *buffer;
        void *retlen;
    } item[8];
    struct process_sample {
        unsigned long pid, bufio, cputim, dio, pageflts, wssize;
        unsigned long login_time[2];
    } sample;
    unsigned long pid, iosb[2], clock_value[2];
    unsigned char key[32], nonce_digest[32];
    sshd_sha256 hash;
    int status, i;

#define JPI_ITEM(N, CODE, FIELD) do { \
    item[N].length = sizeof(sample.FIELD); \
    item[N].code = CODE; \
    item[N].buffer = &sample.FIELD; \
    item[N].retlen = 0; \
} while (0)
    JPI_ITEM(0, JPI$_PID, pid);
    JPI_ITEM(1, JPI$_BUFIO, bufio);
    JPI_ITEM(2, JPI$_DIRIO, dio);
    JPI_ITEM(3, JPI$_CPUTIM, cputim);
    JPI_ITEM(4, JPI$_PAGEFLTS, pageflts);
    JPI_ITEM(5, JPI$_WSSIZE, wssize);
    JPI_ITEM(6, JPI$_LOGINTIM, login_time);
    memset(&item[7], 0, sizeof(item[7]));
#undef JPI_ITEM

    sshd_sha256_init(&hash);
    sshd_sha256_update(&hash, "ssh-vms-vms-input-v1", 20);
    sshd_sha256_update(&hash, seed, 44);
    pid = (unsigned long)-1;
    for (i = 0; i < 256; ++i) {
        memset(&sample, 0, sizeof(sample));
        status = SYS$GETJPIW(8, &pid, 0, item, iosb, 0, 0);
        if (status == SS$_NOMOREPROC) break;
        if (status == SS$_NORMAL)
            sshd_sha256_update(&hash, &sample, sizeof(sample));
        else if (status != SS$_NOPRIV && status != SS$_SUSPENDED)
            break;
    }
    if (SYS$GETTIM(clock_value) & 1)
        sshd_sha256_update(&hash, clock_value, sizeof(clock_value));
    sshd_sha256_final(&hash, key);

    sshd_sha256_init(&hash);
    sshd_sha256_update(&hash, "ssh-vms-vms-nonce-v1", 20);
    sshd_sha256_update(&hash, seed, 44);
    sshd_sha256_update(&hash, key, sizeof(key));
    sshd_sha256_final(&hash, nonce_digest);
    memcpy(seed, key, 32);
    memcpy(seed + 32, nonce_digest, 12);
    memset(key, 0, sizeof(key));
    memset(nonce_digest, 0, sizeof(nonce_digest));
    memset(&sample, 0, sizeof(sample));
}



/* ---- system state collector, adapted from OpenSSL's rand_vms.c (data_collect_method) ----
 *
 * OpenSSL (providers/implementations/rands/seeding/rand_vms.c, Apache License 2.0) collects, when SYS$GET_ENTROPY is missing,
 * $GETDVI on SYS$SYSDEVICE, $GETJPI of its own process, $GETSYI and about 134 $GETRMI counters (about 724 bytes), and credits
 * them at 1 bit per 20 bits of data. This is the same collection with the item list checked against OpenVMS VAX V7.3: all 90
 * of OpenSSL's 32-bit system-wide $GETRMI items exist there under the same names and answer (its 64-bit CPU-mode and lock
 * manager items are newer; V7.3's RMI$_MODES block, nine longwords of CPU-mode ticks, stands in, and RMI$_SYSTIME is the
 * clock). The items from 4096 to 4106 are not asked for singly: on V7.3 they write past a short buffer (doc/entropy-probe.md).
 *
 * The bytes are hashed into the conditioner and NOT credited as entropy. OpenSSL's 1 bit per 20 is far above what was
 * measured here (doc/entropy-probe.md sections 3 and 8: about one bit per 0.3 s sample at best under load, near zero idle,
 * the items strongly correlated and partly attacker-influenced), so this adds uniqueness and a little unpredictability, and no
 * claim. Cost on the target: about 0.1 s. Names, in order: COLPG MWAIT CEF PFW LEF LEFO HIB HIBO SUSP SUSPO FPG COM COMO CUR FAULTS PREADS PWRITES PWRITIO PREADIO GVALFLTS WRTINPROG FREFLTS DZROFLTS SYSFAULTS ISWPCNT DIRIO BUFIO MBREADS MBWRITES LOGNAM FCPCALLS FCPREAD FCPWRITE FCPCACHE FCPCPU FCPHIT FCPSPLIT FCPFAULT ENQNEW ENQCVT DEQ BLKAST ENQWAIT ENQNOTQD DLCKSRCH DLCKFND NUMLOCKS NUMRES ARRLOCPK DEPLOCPK ARRTRAPK TRCNGLOS RCVBUFFL ENQNEWLOC ENQNEWIN ENQNEWOUT ENQCVTLOC ENQCVTIN ENQCVTOUT DEQLOC DEQIN DEQOUT BLKLOC BLKIN BLKOUT DIRIN DIROUT ACCESS ALLOC FCPCREATE VOLWAIT FCPTURN FCPERASE OPENS FIDHIT FIDMISS FILHDR_HIT DIRFCB_HIT DIRFCB_MISS DIRDATA_HIT EXTHIT EXTMISS QUOHIT QUOMISS STORAGMAP_HIT VOLLCK SYNCHLCK SYNCHWAIT ACCLCK XQPCACHEWAIT */
static const unsigned short rmi_codes[] = {
    4107, 4108, 4109, 4110, 4111, 4112, 4113, 4114, 4115, 4116, 4117, 4118, 4119, 4120, 4126,
    4127, 4128, 4129, 4130, 4131, 4132, 4133, 4135, 4136, 4149, 4150, 4151, 4152, 4153, 4154,
    4155, 4156, 4157, 4158, 4159, 4160, 4161, 4162, 4163, 4164, 4165, 4166, 4167, 4168, 4169,
    4170, 4171, 4172, 4173, 4174, 4175, 4176, 4177, 4205, 4206, 4207, 4208, 4209, 4210, 4211,
    4212, 4213, 4214, 4215, 4216, 4217, 4218, 8432, 8433, 8434, 8435, 8436, 8437, 8438, 8439,
    8440, 8441, 8442, 8443, 8444, 8445, 8446, 8447, 8448, 8449, 8450, 8451, 8452, 8453, 8454,
};
#define RMI_COUNT (sizeof(rmi_codes) / sizeof(rmi_codes[0]))
#define RMI_SLOT 16        /* each answer gets its own 16 bytes: nothing in the list is longer than 8 */

struct rmi_entry { unsigned short len, code; void *addr; unsigned short *retlen; };

static unsigned int state_batch_ok, state_batch_failed;     /* for the probe: did the single $GETRMI call with the whole list work */

void sshd_vms_state_stats(unsigned int *batch_ok, unsigned int *batch_failed)
{
    *batch_ok = state_batch_ok;
    *batch_failed = state_batch_failed;
}

static int rmi_call(struct rmi_entry *list, unsigned long efn)
{
    unsigned long iosb[2] = { 0, 0 };
    int status = SYS$GETRMI(efn, 0, 0, list, iosb, 0, 0);
    if (status & 1) status = SYS$SYNCH(efn, iosb);
    return (status & 1) && (iosb[0] & 1);
}

static void hash_system_state(sshd_sha256 *h)
{
    static unsigned char slot[RMI_COUNT][RMI_SLOT];
    static struct rmi_entry list[RMI_COUNT + 1];
    unsigned char modes[64], systime[16];
    struct { unsigned short length, code; void *buffer; void *retlen; } ji[11];
    struct { unsigned short length, code; void *buffer; void *retlen; } di[3], si[2];
    struct { unsigned short length; unsigned char dtype, class_; char *pointer; } dev = { 14, 14, 1, "SYS$SYSDEVICE:" };
    unsigned long dvi[2], jpi[10], iosb[2], pagefile = 0, efn = 0;
    unsigned long jpi_login[2], jpi_last[2], clock_value[2];
    unsigned short ret = 0;
    unsigned int i;

    /* $GETDVI: error count and reference count of the system disk */
    memset(dvi, 0, sizeof(dvi));
    di[0].length = 4; di[0].code = DVI$_ERRCNT; di[0].buffer = &dvi[0]; di[0].retlen = 0;
    di[1].length = 4; di[1].code = DVI$_REFCNT; di[1].buffer = &dvi[1]; di[1].retlen = 0;
    memset(&di[2], 0, sizeof(di[2]));
    if ((SYS$GETDVIW(0, 0, &dev, di, iosb, 0, 0, 0) & 1) == 0) dvi[0] = dvi[1] = 0;
    sshd_sha256_update(h, dvi, sizeof(dvi));

    /* $GETJPI: this process (pid 0) */
    memset(jpi, 0, sizeof(jpi));
    memset(jpi_login, 0, sizeof(jpi_login));
    memset(jpi_last, 0, sizeof(jpi_last));
#define JI(N, CODE, PTR, LEN) do { ji[N].length = LEN; ji[N].code = CODE; ji[N].buffer = PTR; ji[N].retlen = 0; } while (0)
    JI(0, JPI$_BUFIO, &jpi[0], 4);      JI(1, JPI$_CPUTIM, &jpi[1], 4);     JI(2, JPI$_DIRIO, &jpi[2], 4);
    JI(3, JPI$_IMAGECOUNT, &jpi[3], 4); JI(4, JPI$_PAGEFLTS, &jpi[4], 4);   JI(5, JPI$_PID, &jpi[5], 4);
    JI(6, JPI$_PPGCNT, &jpi[6], 4);     JI(7, JPI$_WSPEAK, &jpi[7], 4);     JI(8, JPI$_LOGINTIM, jpi_login, 8);
    JI(9, JPI$_LAST_LOGIN_I, jpi_last, 8);
#undef JI
    memset(&ji[10], 0, sizeof(ji[10]));
    SYS$GETJPIW(0, 0, 0, ji, iosb, 0, 0);
    sshd_sha256_update(h, jpi, sizeof(jpi));
    sshd_sha256_update(h, jpi_login, sizeof(jpi_login));
    sshd_sha256_update(h, jpi_last, sizeof(jpi_last));

    /* $GETSYI: free page file */
    si[0].length = 4; si[0].code = SYI$_PAGEFILE_FREE; si[0].buffer = &pagefile; si[0].retlen = 0;
    memset(&si[1], 0, sizeof(si[1]));
    SYS$GETSYIW(0, 0, 0, si, iosb, 0, 0);
    sshd_sha256_update(h, &pagefile, sizeof(pagefile));

    /* $GETRMI: the system-wide counters. One call for the whole list; if the service refuses it (any item it does not know),
     * ask one at a time and keep what answers. RMI has no synchronous form, so an event flag and $SYNCH. */
    if (LIB$GET_EF(&efn) & 1) {
        memset(slot, 0, sizeof(slot));
        for (i = 0; i < RMI_COUNT; i++) {
            list[i].len = 4; list[i].code = rmi_codes[i]; list[i].addr = slot[i]; list[i].retlen = &ret;
        }
        memset(&list[RMI_COUNT], 0, sizeof(list[RMI_COUNT]));
        if (rmi_call(list, efn)) state_batch_ok++;
        else {
            state_batch_failed++;
            for (i = 0; i < RMI_COUNT; i++) {
                struct rmi_entry one[2];
                memset(one, 0, sizeof(one));
                one[0] = list[i];
                memset(slot[i], 0, RMI_SLOT);
                if (!rmi_call(one, efn)) memset(slot[i], 0, RMI_SLOT);
            }
        }
        sshd_sha256_update(h, slot, sizeof(slot));
        /* the CPU-mode block and the clock, each with room to spare */
        {
            struct rmi_entry two[3];
            memset(modes, 0, sizeof(modes)); memset(systime, 0, sizeof(systime)); memset(two, 0, sizeof(two));
            two[0].len = sizeof(modes); two[0].code = 4096; two[0].addr = modes; two[0].retlen = &ret;       /* RMI$_MODES */
            two[1].len = sizeof(systime); two[1].code = 4221; two[1].addr = systime; two[1].retlen = &ret;   /* RMI$_SYSTIME */
            rmi_call(two, efn);
            sshd_sha256_update(h, modes, sizeof(modes));
            sshd_sha256_update(h, systime, sizeof(systime));
        }
        LIB$FREE_EF(&efn);
    }
    if (SYS$GETTIM(clock_value) & 1) sshd_sha256_update(h, clock_value, sizeof(clock_value));
}

/* Replace seed with a hash of itself and the system state (the same shape as sshd_vms_mix_entropy). Not credited. */
void sshd_vms_mix_system_state(unsigned char seed[44])
{
    sshd_sha256 h;
    unsigned char key[32], nonce_digest[32];

    sshd_sha256_init(&h);
    sshd_sha256_update(&h, "ssh-vms-sysstate-v1", 19);
    sshd_sha256_update(&h, seed, 44);
    hash_system_state(&h);
    sshd_sha256_final(&h, key);
    sshd_sha256_init(&h);
    sshd_sha256_update(&h, "ssh-vms-sysstate-nonce-v1", 25);
    sshd_sha256_update(&h, seed, 44);
    sshd_sha256_update(&h, key, sizeof(key));
    sshd_sha256_final(&h, nonce_digest);
    memcpy(seed, key, 32);
    memcpy(seed + 32, nonce_digest, 12);
    memset(key, 0, sizeof(key));
    memset(nonce_digest, 0, sizeof(nonce_digest));
}

/* 512 rounds (about 10 s): measured on the target (doc/entropy-probe.md section 8) one round of the scan gives about
 * 1.4 bits (min-entropy of the change in the spin phase) and the phases are strongly correlated from round to round, so
 * 24 rounds were only worth a few tens of bits. */
#define BOOT_ROUNDS 512

int sshd_vms_bootstrap_entropy(unsigned char out[44])
{
    unsigned long t0[2], t1[2], spins, tick, prev_spins = 0, changed = 0;
    unsigned char seed[44];
    int r, i;

    memset(seed, 0, sizeof(seed));
    for (r = 0; r < BOOT_ROUNDS; ++r) {
        sshd_vms_mix_entropy(seed);     /* process table + clock, chained through the seed */
        if (r % 16 == 15) sshd_vms_mix_system_state(seed);   /* OpenSSL-style system counters, 32 times */
        /* Jitter: how many reads of the clock fit in one clock tick depends on where the
         * tick falls against this process's progress and on interrupts. The scan above
         * and the counters it reads shift that phase from round to round. */
        if (!(SYS$GETTIM(t0) & 1)) return -1;
        spins = 0;
        do {
            if (!(SYS$GETTIM(t1) & 1)) return -1;
            ++spins;
        } while (t1[0] == t0[0] && t1[1] == t0[1] && spins < 2000000UL);
        tick = t1[0] - t0[0];
        seed[r % 44] ^= (unsigned char)spins;
        seed[(r + 11) % 44] ^= (unsigned char)(spins >> 8);
        seed[(r + 22) % 44] ^= (unsigned char)t1[0];
        seed[(r + 33) % 44] ^= (unsigned char)tick;
        /* health test, fail closed: a clock that never moves, or a machine so quiet that the phase does not change,
         * is not a source (the phase must differ from the previous round's in at least a quarter of the rounds) */
        if (r > 0 && spins != prev_spins) changed++;
        prev_spins = spins;
    }
    if (changed < BOOT_ROUNDS / 4) return -1;
    sshd_vms_mix_entropy(seed);
    sshd_vms_mix_system_state(seed);
    memcpy(out, seed, 44);
    for (i = 0; i < 44; ++i) seed[i] = 0;
    return 0;
}

#include <iodef.h>
#include <stdio.h>
#include "sshd_keytime.h"
extern int SYS$ASSIGN(), SYS$QIOW(), SYS$DASSGN();

/* a VMS string descriptor (DSC$K_DTYPE_T, DSC$K_CLASS_S) for the terminal's logical name */
static struct { unsigned short length; unsigned char dtype, class_; char *pointer; } cmd_dsc = { 11, 14, 1, "SYS$COMMAND" };

int sshd_vms_terminal_kind(unsigned short chan, char *name, unsigned int name_size)
{
    struct { unsigned short length, code; void *buffer; void *retlen; } di[2];
    char dev[64];
    unsigned short got = 0;
    unsigned long iosb[2];
    int status;
    memset(dev, 0, sizeof(dev));
    di[0].length = sizeof(dev) - 1; di[0].code = DVI$_DEVNAM; di[0].buffer = dev; di[0].retlen = &got;
    memset(&di[1], 0, sizeof(di[1]));
    status = SYS$GETDVIW(0, chan, 0, di, iosb, 0, 0, 0);
    if (!(status & 1) || !(iosb[0] & 1)) { if (name_size) name[0] = 0; return -1; }
    dev[got < sizeof(dev) ? got : sizeof(dev) - 1] = 0;
    if (name_size) { strncpy(name, dev, name_size - 1); name[name_size - 1] = 0; }
    {
        const char *d = dev[0] == '_' ? dev + 1 : dev;
        if (!strncmp(d, "OPA", 3) || !strncmp(d, "TTA", 3) || !strncmp(d, "TXA", 3) || !strncmp(d, "TTB", 3)) return 1;
        if (!strncmp(d, "TNA", 3) || !strncmp(d, "NTY", 3) || !strncmp(d, "RTA", 3) || !strncmp(d, "TWA", 3) ||
            !strncmp(d, "LTA", 3) || !strncmp(d, "FTA", 3) || !strncmp(d, "VTA", 3)) return 0;
    }
    return -1;
}

int sshd_vms_typed_entropy(unsigned char out[44], unsigned int want_bits)
{
    unsigned short chan;
    struct { unsigned short status, count; unsigned long info; } iosb;
    sshd_keytime kt;
    sshd_sha256 h;
    unsigned char c, digest[32], nonce[32], rec[10];
    unsigned long q[2], q2[2], phase, n;
    unsigned int credit;
    int status;

    status = SYS$ASSIGN(&cmd_dsc, &chan, 0, 0);
    if (!(status & 1)) return -1;
    sshd_keytime_init(&kt);
    sshd_sha256_init(&h);
    sshd_sha256_update(&h, "ssh-vms-typed-v1", 16);
    {
        char tt[32];
        int kind = sshd_vms_terminal_kind(chan, tt, sizeof(tt));
        if (kind == 0)
            printf("NOTE: %s is a NETWORK terminal. The key timings cross the network and can be seen by anyone who can see this\n"
                   "connection (telnet: every keystroke; SSH: OpenSSH 9.5+ hides them on the wire at 20 ms steps, which also coarsens what\n"
                   "this program sees). The credited bits count only against an attacker who cannot see your typing.\n", tt);
        else if (kind == 1) printf("%s is a local terminal.\n", tt);
    }
    printf("Type random keys at your own irregular pace (nothing is echoed). Stop and start, vary the keys.\n"
           "A held key, a steady rhythm or a pasted text earns nothing. Working until %u bits are credited.\n", want_bits);
    while (kt.credit < want_bits) {
        status = SYS$QIOW(2, chan, IO$_READVBLK | IO$M_NOECHO, &iosb, 0, 0, &c, 1, 0, 0, 0, 0);
        if (!(status & 1) || !(iosb.status & 1)) { SYS$DASSGN(chan); return -1; }
        SYS$GETTIM(q);
        n = 0;                                          /* spins to the next tick edge: the sub-tick phase */
        do { SYS$GETTIM(q2); n++; } while (q2[0] == q[0] && n < 1000000UL);
        phase = n;
        credit = sshd_keytime_add(&kt, q[0], c);
        rec[0] = c;
        memcpy(rec + 1, &q[0], 4);
        memcpy(rec + 5, &phase, 4);
        rec[9] = (unsigned char)credit;
        sshd_sha256_update(&h, rec, sizeof(rec));
        printf("\r%3u of %u bits (%d keys)   ", kt.credit < want_bits ? kt.credit : want_bits, want_bits, kt.keys);
        fflush(stdout);
    }
    printf("\nDone.\n");
    SYS$DASSGN(chan);
    sshd_sha256_final(&h, digest);
    sshd_sha256_init(&h);
    sshd_sha256_update(&h, "ssh-vms-typed-nonce-v1", 22);
    sshd_sha256_update(&h, digest, 32);
    sshd_sha256_final(&h, nonce);
    memcpy(out, digest, 32);
    memcpy(out + 32, nonce, 12);
    sshd_vms_mix_entropy(out);                          /* and the system's own state on top */
    sshd_vms_mix_system_state(out);
    memset(digest, 0, sizeof(digest));
    memset(nonce, 0, sizeof(nonce));
    return 0;
}
#else
void sshd_vms_mix_entropy(unsigned char seed[44])
{
    (void)seed;
}

void sshd_vms_mix_system_state(unsigned char seed[44])
{
    (void)seed;
}

void sshd_vms_state_stats(unsigned int *batch_ok, unsigned int *batch_failed)
{
    *batch_ok = 0;
    *batch_failed = 0;
}

int sshd_vms_bootstrap_entropy(unsigned char out[44])
{
    (void)out;
    return -1;
}

int sshd_vms_typed_entropy(unsigned char out[44], unsigned int want_bits)
{
    (void)out; (void)want_bits;
    return -1;
}
#endif
