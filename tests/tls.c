/* Test only inside tests/isolated.sh, on loopback. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#include <errno.h>
#define ok(x) do { if ((x)<0) {perror(#x);exit(2);} } while(0)
static int total,bad;
static void probe(int family,int port,unsigned char *data,size_t len,int blocked) {
  struct sockaddr_storage ss={0};
  socklen_t sl;
  if(family==AF_INET) {
    struct sockaddr_in *v=(void*)&ss; sl=sizeof *v;
    v->sin_family=family; v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);v->sin_port=htons(port);
  } else {
    struct sockaddr_in6 *v=(void*)&ss; sl=sizeof *v;
    v->sin6_family=family;v->sin6_addr=in6addr_loopback;v->sin6_port=htons(port);
  }
  int srv=socket(family,SOCK_STREAM,0),c=socket(family,SOCK_STREAM,0),one=1;
  ok(srv);ok(c);ok(setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one));
  ok(bind(srv,(void*)&ss,sl));ok(listen(srv,1));ok(connect(c,(void*)&ss,sl));
  int conn=accept(srv,NULL,NULL);ok(conn);
  int n=send(c,data,len,0);
  if(n<0 && errno!=EPERM){perror("send");exit(2);}
  struct pollfd p={.fd=conn,.events=POLLIN};
  int r=poll(&p,1,80);ok(r);
  if((r>0)==blocked){bad++;fprintf(stderr,"FAIL TLS case=%d port=%d expected block=%d\n",total,port,blocked);}
  total++;close(c);close(conn);close(srv);
}
int main(int argc,char **argv){
  if(argc!=3)return 2;
  for(int f=0;f<=1;f++)for(int ver=12;ver<=13;ver++)for(int i=0;i<76;i++){
    char name[512];unsigned char buf[8192];
    snprintf(name,sizeof name,"%s/hello-%d-%d",argv[1],ver,i);
    FILE *fd=fopen(name,"rb");if(!fd)return 2;
    size_t n=fread(buf,1,sizeof buf,fd);fclose(fd);
    if(n<80 || n>=sizeof buf)return 2;
    int family=f?AF_INET6:AF_INET;
    probe(family,443,buf,n,atoi(argv[2]) && (i<8 || (i>=12 && i<18) || (i>=24 && i<32 && i%2==0) || (i>=36 && i<72 && i%2==0)));
    if(i==0) {
      probe(family,8443,buf,n,0);
      buf[5]=2;
      probe(family,443,buf,n,0);
      buf[5]=1;
      probe(family,443,buf,60,0);
    }
  }
  printf("TLS on=%s passed %d/%d\n",argv[2],total-bad,total);
  return bad!=0;
}
