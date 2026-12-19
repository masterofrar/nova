#include <stdio.h>
int main(){ int size=1200; long total=0;
 for(int py=0;py<size;py++)for(int px=0;px<size;px++){
  double cx=px*3.0/size-2.0, cy=py*2.0/size-1.0, x=0,y=0; int it=0;
  while(it<200 && x*x+y*y<=4.0){double t=x*x-y*y+cx; y=2.0*x*y+cy; x=t; it++;}
  total+=it;}
 printf("%ld\n",total);}
