/* ChaCha20 conditioner. Initialization fails without external entropy.
 */
#include "sshd_rng.h"
#include <string.h>
extern void vms_chacha20_block(unsigned char out[64], const unsigned char key[32],
                               const unsigned char nonce[12], unsigned long counter);
void sshd_rng_clear(sshd_rng *r){volatile unsigned char *p=(volatile unsigned char *)r;size_t i;for(i=0;i<sizeof(*r);i++)p[i]=0;}
int sshd_rng_init(sshd_rng *r, int (*entropy)(unsigned char *, size_t, void *), void *arg){
    unsigned char seed[44];
    sshd_rng_clear(r);
    if (!entropy || entropy(seed,sizeof(seed),arg)!=0) return -1;
    memcpy(r->key,seed,32);memcpy(r->nonce,seed+32,12);
    memset(seed,0,sizeof(seed));r->ready=1;return 0;
}
int sshd_rng_bytes(sshd_rng *r,unsigned char *out,size_t len){
    unsigned char block[64];size_t n;
    if(!r->ready)return -1;
    while(len){
        if(r->counter==0xffffffffUL)return -1;
        vms_chacha20_block(block,r->key,r->nonce,r->counter++);
        n=len<64?len:64;memcpy(out,block,n);out+=n;len-=n;
    }
    if(r->counter==0xffffffffUL)return -1;
    vms_chacha20_block(block,r->key,r->nonce,r->counter++);
    memcpy(r->key,block,32);memcpy(r->nonce,block+32,12);
    r->counter=0;
    memset(block,0,sizeof(block));
    return 0;
}
