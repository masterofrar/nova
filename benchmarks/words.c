#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct E { char *k; long v; struct E *next; } E;
#define NB 65536
static unsigned long h(const char*s){unsigned long x=1469598103934665603UL; while(*s){x^=(unsigned char)*s++; x*=1099511628211UL;} return x;}
int main(){ E*tab[NB]={0}; long seed=12345, size=0;
 for(int i=0;i<2000000;i++){ seed=(seed*1103515245+12345)%2147483648L; char key[32]; snprintf(key,32,"w%ld",seed%50000);
  unsigned long b=h(key)&(NB-1); E*e=tab[b]; while(e&&strcmp(e->k,key))e=e->next;
  if(!e){e=malloc(sizeof(E)); e->k=strdup(key); e->v=0; e->next=tab[b]; tab[b]=e; size++;} e->v++; }
 long best=0; for(int b=0;b<NB;b++)for(E*e=tab[b];e;e=e->next)if(e->v>best)best=e->v;
 printf("%ld %ld\n",size,best);}
