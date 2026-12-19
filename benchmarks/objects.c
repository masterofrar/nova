#include <stdio.h>
#include <stdlib.h>
#include <math.h>
typedef struct {double x,y,vx,vy;} P;
int main(){ int n=200000; P*ps=malloc(sizeof(P)*n);
 for(int i=0;i<n;i++){double f=i; ps[i]=(P){fmod(f,100.0),fmod(f*7.0,100.0),fmod(f,13.0)-6.0,fmod(f,7.0)-3.0};}
 for(int s=0;s<200;s++)for(int i=0;i<n;i++){P*p=&ps[i]; p->x+=p->vx*0.01; p->y+=p->vy*0.01;
   if(p->x<0.0||p->x>100.0)p->vx=-p->vx; if(p->y<0.0||p->y>100.0)p->vy=-p->vy;}
 double sx=0; for(int i=0;i<n;i++)sx+=ps[i].x+ps[i].y;
 printf("%ld\n",(long)(sx*1000.0));}
