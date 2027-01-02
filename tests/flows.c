#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <poll.h>
#include <arpa/inet.h>
#define ok(x) do{if ((x)<0) {perror(#x);exit(2);}}while(0)
static int total=0,bad=0;
static void check(int fam,int sack,unsigned id,unsigned flip,int mode,int bytes){
 struct sockaddr_storage st={0},back;
 socklen_t slen,sl=sizeof back;
 if(fam==AF_INET){
  struct sockaddr_in *v=(void*)&st;v->sin_family=fam;v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);slen=sizeof *v;
 }else{
  struct sockaddr_in6 *v=(void*)&st;v->sin6_family=fam;v->sin6_addr=in6addr_loopback;slen=sizeof *v;
 }
 int srv=socket(fam,SOCK_DGRAM,0),c=socket(fam,SOCK_DGRAM,0);ok(srv);ok(c);
 ok(bind(srv,(void*)&st,slen));ok(getsockname(srv,(void*)&st,&slen));ok(connect(c,(void*)&st,slen));
 unsigned char syn[20]={0x41,0,0x55,0x11,1,1,1,1,0,0,0,0,0,1,0,0,0,77,0,0},msg[384]={0};
 syn[2]=id>>8; syn[3]=id&255;
 ok(send(c,syn,20,0));ok(recvfrom(srv,msg,sizeof msg,0,(void*)&back,&sl));
 msg[0]=0x21;msg[19]=77;
 ok(sendto(srv,msg,20,0,(void*)&back,sl));ok(recv(c,msg,sizeof msg,0));
 msg[0]=0x01;msg[1]=sack?1:0;unsigned newid=((id+1)^flip)&65535;msg[2]=newid>>8;msg[3]=newid&255;msg[9]=2;msg[17]=78;msg[19]=5;msg[21]=sack==2?4:sack==3?252:sack==4?3:12;
 int n=send(c,msg,bytes == -2 ? 95 : 20+(sack?2+msg[21]:0)+bytes,0);
 if(n<0 && errno!=EPERM){perror("send");exit(2);}
 struct pollfd p={.fd=srv,.events=POLLIN};int r=poll(&p,1,n<0?0:50);ok(r);
 int blocked=mode==2?flip==0:(mode==1 && !sack && (flip&3)==0);
 if(bytes != -2)blocked=bytes>0 && sack!=4 && flip==0;
 if((r>0)==blocked || (blocked && n>=0)){bad++;printf("FAIL flow fam=%d sack=%d id=%d expected block=%d\n",fam,sack,(int)id,blocked);}
 total++;close(c);close(srv);
}
int main(int argc,char **argv){
 if(argc!=2)return 2;
 for(int f=0;f<=1;f++)for(int s=0;s<=2;s++){
   for(unsigned int bit=0;bit<16;bit++){
      unsigned id=(1u<<bit)-1;
      check(f?AF_INET6:AF_INET,s,id,0,atoi(argv[1]),-2);
      check(f?AF_INET6:AF_INET,s,0xa353,1u<<bit,atoi(argv[1]),-2);
   }
   check(f?AF_INET6:AF_INET,s,65535,0,atoi(argv[1]),-2);
   check(f?AF_INET6:AF_INET,s,0x55ab,0,atoi(argv[1]),-2);
 }
 if(atoi(argv[1])==2){
   const int sizes[]={-1,0,1,19,20,40};
   for(int f=0;f<=1;f++)for(int s=0;s<5;s++){
     for(size_t t=0;t<sizeof sizes/sizeof sizes[0];t++){
       check(f?AF_INET6:AF_INET,s,65535,0,2,sizes[t]);
       check(f?AF_INET6:AF_INET,s,65535,1,2,sizes[t]);
     }
   }
 }
 printf("uTP flows mode=%s passed %d/%d\n",argv[1],total-bad,total);
 return bad!=0;
}
