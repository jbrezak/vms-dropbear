#ifndef SSHD_KEYTIME_H
#define SSHD_KEYTIME_H
/* Credit rule for typed-key timing (the console seeding mode of sshkeygen, doc/entropy-probe.md).
 *
 * Each key is timestamped on the VAX's 10 ms clock with a sub-tick phase (spins to the next tick edge). The credit
 * for a key follows Linux's add_timer_randomness: the interval to the previous key, its first, second and third order
 * differences, and the smallest absolute difference decides, so a metronome (constant or arithmetic intervals), a key
 * held down (autorepeat) and a key typed back to back give nothing. The credit is also capped per key and zero for
 * a key equal to the last few. Human intervals jitter by many ticks, so typed input earns a few bits per key. The credit is
 * against an attacker who cannot see the typing: on an emulated VAX every session crosses a network, and anyone who can see that
 * connection sees the timing (telnet: every key; SSH: OpenSSH 9.5+ pads to 20 ms steps, which also coarsens what is measured here).
 * Pure integer code; the VAX terminal read lives in sshd_vms_entropy.c. */
#define KEYTIME_MAX_CREDIT 3          /* bits per key, however irregular the interval */
#define KEYTIME_TICK 100000UL         /* 10 ms in the clock's 100 ns units */
#define KEYTIME_WARMUP 6              /* keys before any credit: the differences need history to mean anything */

typedef struct {
    unsigned long prev_tick;          /* clock of the previous key (100 ns units, low longword) */
    long dt, d1, d2;                  /* previous interval, first and second differences, in ticks */
    unsigned char last[4];            /* last four keys, to refuse a held or repeated key */
    int keys, started;
    unsigned int credit;              /* bits credited so far */
} sshd_keytime;

void sshd_keytime_init(sshd_keytime *k);
/* Account one key. tick is the clock's low longword, ch the key. Returns the bits credited for this key. */
unsigned int sshd_keytime_add(sshd_keytime *k, unsigned long tick, unsigned char ch);
#endif
