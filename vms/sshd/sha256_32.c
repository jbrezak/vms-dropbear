/* SHA-256, RFC 6234/FIPS 180-4, 32-bit C for VAX. */
#include "sha256_32.h"
#include <string.h>
static const uint32_t k[64] = {
0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL
};
static uint32_t rotr(uint32_t x,unsigned n){return (x>>n)|(x<<(32-n));}
static uint32_t get32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put32(unsigned char *p,uint32_t x){p[0]=(unsigned char)(x>>24);p[1]=(unsigned char)(x>>16);p[2]=(unsigned char)(x>>8);p[3]=(unsigned char)x;}
static void compress(sshd_sha256 *s,const unsigned char block[64]){
    uint32_t w[64],a,b,c,d,e,f,g,h,t1,t2;
    unsigned int i;
    for(i=0;i<16;i++)w[i]=get32(block+4*i);
    for(i=16;i<64;i++)w[i]=(rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10))+w[i-7]+(rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3))+w[i-16];
    a=s->h[0];b=s->h[1];c=s->h[2];d=s->h[3];e=s->h[4];f=s->h[5];g=s->h[6];h=s->h[7];
    for(i=0;i<64;i++){
        t1=h+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^(~e&g))+k[i]+w[i];
        t2=(rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c));
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
    memset(w,0,sizeof(w));
}
void sshd_sha256_init(sshd_sha256 *s){
    static const uint32_t iv[8]={0x6a09e667UL,0xbb67ae85UL,0x3c6ef372UL,0xa54ff53aUL,0x510e527fUL,0x9b05688cUL,0x1f83d9abUL,0x5be0cd19UL};
    memcpy(s->h,iv,sizeof(iv));s->bytes_lo=s->bytes_hi=0;s->used=0;
}
void sshd_sha256_update(sshd_sha256 *s,const void *data,size_t len){
    const unsigned char *p=(const unsigned char *)data;
    size_t original=len;
    while(len){size_t n=64-s->used;if(n>len)n=len;memcpy(s->block+s->used,p,n);s->used+=(unsigned)n;p+=n;len-=n;if(s->used==64){compress(s,s->block);s->used=0;}}
    s->bytes_lo+=(uint32_t)original;if(s->bytes_lo<(uint32_t)original)s->bytes_hi++;
#if !defined(__VMS) && !defined(__VAX)
    s->bytes_hi+=(uint32_t)(original>>32);
#endif
}
void sshd_sha256_final(sshd_sha256 *s,unsigned char digest[32]){
    uint32_t hi=(s->bytes_hi<<3)|(s->bytes_lo>>29),lo=s->bytes_lo<<3;
    unsigned int i;
    s->block[s->used++]=0x80;
    if(s->used>56){memset(s->block+s->used,0,64-s->used);compress(s,s->block);s->used=0;}
    memset(s->block+s->used,0,56-s->used);put32(s->block+56,hi);put32(s->block+60,lo);compress(s,s->block);
    for(i=0;i<8;i++)put32(digest+4*i,s->h[i]);
    memset(s,0,sizeof(*s));
}
