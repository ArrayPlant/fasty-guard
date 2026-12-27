#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <poll.h>
#include <arpa/inet.h>
#define ok(x) if ((x)<0) {perror(#x);exit(2);}
int total=0,bad=0;
void test(int fam,int type,const char *label,const char *data,size_t len,int blocked) {
 struct sockaddr_storage st={0};
 socklen_t slen;
 if (fam==AF_INET) {
  struct sockaddr_in *v=(void*)&st;
  v->sin_family=fam; v->sin_addr.s_addr=htonl(INADDR_LOOPBACK); slen=sizeof *v;
 } else {
  struct sockaddr_in6 *v=(void*)&st;
  v->sin6_family=fam;v->sin6_addr=in6addr_loopback;slen=sizeof *v;
 }
 int srv=socket(fam,type,0),c=socket(fam,type,0),r=srv;
 ok(srv);ok(c);ok(bind(srv,(void*)&st,slen));ok(getsockname(srv,(void*)&st,&slen));
 if(type==SOCK_STREAM){ok(listen(srv,1));}
 ok(connect(c,(void*)&st,slen));
 if(type==SOCK_STREAM){r=accept(srv,NULL,NULL);ok(r);}
 int n=send(c,data,len,0);
 if(n<0 && errno!=EPERM){perror("send");exit(2);}
 struct pollfd p={.fd=r,.events=POLLIN};int result=poll(&p,1,n<0?0:30);ok(result);
 if (type==SOCK_DGRAM && blocked && n>=0) {bad++;printf("FAIL accepted UDP %s\n",label);}
 int got= result>0 && (p.revents&POLLIN);
 if(got==blocked){bad++;printf("FAIL %s v%d got=%d block=%d\n",label,fam==AF_INET?4:6,got,blocked);}
 total++;
 if(r!=srv)close(r);
 close(srv);close(c);
}
int main(int argc,char **argv){
 if(argc!=3)return 2;
 int drop=atoi(argv[1]); int ismax=atoi(argv[2]);
 char udp[]="d1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:q9:get_peers1:t2:ab1:y1:qe";
 char tr[]="\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x01\x02\x03\x04";
 char h[68]="\x13" "BitTorrent protocol";
 for(int i=0;i<2;i++){
  int f=i?AF_INET6:AF_INET;
  test(f,SOCK_DGRAM,"DHT",udp,sizeof udp-1,drop);
  test(f,SOCK_DGRAM,"UDP tracker",tr,sizeof tr-1,drop);
  test(f,SOCK_STREAM,"peer handshake",h,sizeof h,drop);
  udp[7]++;tr[11]++;h[19]++;
  test(f,SOCK_DGRAM,"UDP no match",udp,sizeof udp-1,0);
  test(f,SOCK_DGRAM,"tracker near miss",tr,sizeof tr-1,0);
  test(f,SOCK_STREAM,"handshake near miss",h,sizeof h,0);
  udp[7]--;tr[11]--;h[19]--;
  char announce[98]={0};announce[11]=1;announce[97]=1;
  memcpy(announce+36,"-qB5000-",8);
  test(f,SOCK_DGRAM,"UDP announce",announce,sizeof announce,drop);
  memcpy(announce+36,"-KT5000-",8);
  test(f,SOCK_DGRAM,"other announce",announce,sizeof announce,ismax);
  announce[83]=7;
  test(f,SOCK_DGRAM,"UDP announce near miss",announce,sizeof announce,0);
  unsigned char syn[20]={0x41,0,0x55,0x11,1,1,1,1,0,0,0,0,0,1,0,0,0,1,0,0};
  test(f,SOCK_DGRAM,"strict syn",(void*)syn,20,ismax);
  syn[17]=77;
  test(f,SOCK_DGRAM,"syn uncertain",(void*)syn,20,0);
  char search[]="BT-SEARCH * HTTP/1.1\r\nHost: local\r\nPort: 1133\r\nInfohash: 1234567890123456789012345678901234567890\r\n\r\n";
  test(f,SOCK_DGRAM,"BT search",search,strlen(search),ismax);
  search[1]='Q';
  test(f,SOCK_DGRAM,"BT search near miss",search,strlen(search),0);
  const char *qs[]={"9:get_peers","13:announce_peer","9:find_node"};
  const char *start[]={"d1:q","d1:y1:q1:q","d1:t2:ee1:y1:q1:q","d1:t4:eeff1:y1:q1:q"};
  for(int j=0;j<3;j++)for(int k=0;k<4;k++){
    char msg[220]; snprintf(msg,sizeof msg,"%s%s1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890ee",start[k],qs[j]);
    test(f,SOCK_DGRAM,"DHT alternate",msg,strlen(msg),ismax);
  }
  for(int j=0;j<=128;j+=4){
    char pkt[240]={0x01};
    if(j){pkt[1]=1;pkt[21]=j;}
    int off=j?22+j:20;memcpy(pkt+off,h,68);
    test(f,SOCK_DGRAM,"uTP + SACK",pkt,off+68,j>32?ismax:drop);
    if(j==128){pkt[off+19]++;test(f,SOCK_DGRAM,"SACK near miss",pkt,off+68,0);}
  }
  const char *http[]={"/announce","/scrape","/announce.php","/scrape.php","/tracker/announce","/0123456789abcdef0123456789abcdef/announce","/0123456789abcdef0123456789abcdef/scrape"};
  for(int j=0;j<7;j++){
    char msg[180];snprintf(msg,sizeof msg,"GET %s?info_hash=demo HTTP/1.1\r\n\r\n",http[j]);
    test(f,SOCK_STREAM,"GET tracker",msg,strlen(msg),j>=5?ismax:drop);
    snprintf(msg,sizeof msg,"GET %s?page=demo HTTP/1.1\r\n\r\n",http[j]);
    test(f,SOCK_STREAM,"GET ordinary",msg,strlen(msg),0);
  }
  for(int n=0;n<9;n++){
    const char *q[]={"get_peers","find_node","announce_peer","sample_infohashes","ping"};
    for(int y=0;y<2;y++)for(int k=0;k<5;k++){
      char tid[32]="",msg[250];
      if(n) snprintf(tid,sizeof tid,"1:t%d:%.*s",n,n,"abcdefgh");
      snprintf(msg,sizeof msg,"d%s%s1:q%zu:%s1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890ee",tid,y?"1:y1:q":"",strlen(q[k]),q[k]);
      test(f,SOCK_DGRAM,"DHT KRPC",msg,strlen(msg),ismax);
      char *key=strstr(msg,q[k]); if(!key)exit(2);
      key[0]='Z';
      test(f,SOCK_DGRAM,"other RPC",msg,strlen(msg),0);
    }
  }
  const char *paths[]={"/tracker/scrape","/tracker/announce.php","/tracker/scrape.php","/announce/","/scrape/","/bt/announce","/bt/scrape","/announce.php/","/scrape.php/","/announce","/scrape","/announce.php","/scrape.php"};
  for(int k=0;k<13;k++){
    char msg[256];const char *pass=k<9?"":"passkey=0123456789abcdef0123456789abcdef&";
    snprintf(msg,sizeof msg,"GET %s?%sinfo_hash=0123456789abcdef0123 HTTP/1.1\r\n\r\n",paths[k],pass);
    test(f,SOCK_STREAM,"GET aliases",msg,strlen(msg),ismax);
    *strstr(msg,"info_hash")='z';
    test(f,SOCK_STREAM,"other request",msg,strlen(msg),0);
  }
  announce[83]=0;
  memcpy(announce+36,"-Yy1243-",8);
  test(f,SOCK_DGRAM,"BEP20",announce,sizeof announce,ismax);
  announce[40]=0;
  test(f,SOCK_DGRAM,"wrong version",announce,sizeof announce,0);
  const char *methods[]={"9:get_peers","9:find_node","13:announce_peer","17:sample_infohashes","4:ping"};
  for(int n=1;n<=8;n++)for(int k=0;k<5;k++)for(int order=0;order<4;order++){
    char msg[256],tid[24],head[120];
    snprintf(tid,sizeof tid,"1:t%d:%.*s",n,n,"abcdefgh");
    const char *m=methods[k];
    if(order==0)snprintf(head,sizeof head,"d1:q%s%s",m,tid);
    if(order==1)snprintf(head,sizeof head,"d1:q%s%s1:y1:q",m,tid);
    if(order==2)snprintf(head,sizeof head,"d1:y1:q1:q%s%s",m,tid);
    if(order==3)snprintf(head,sizeof head,"d1:y1:q%s1:q%s",tid,m);
    snprintf(msg,sizeof msg,"%s1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890ee",head);
    test(f,SOCK_DGRAM,"ordered DHT",msg,strlen(msg),ismax);
    *strstr(msg,"id20")='z';
    test(f,SOCK_DGRAM,"ordered DHT near miss",msg,strlen(msg),0);
  }
  char versioned[]="d1:v4:DE001:ad2:id20:12345678901234567890e1:q4:ping1:t2:ab1:y1:qe";
  test(f,SOCK_DGRAM,"versioned DHT",versioned,strlen(versioned),ismax);
  for(int n=132;n<=208;n+=4){
    char frame[320]={1,1};frame[21]=(char)n;
    memcpy(frame+22+n,h,68);
    test(f,SOCK_DGRAM,"long SACK",frame,n+90,ismax);
    frame[41+n]^=1;
    test(f,SOCK_DGRAM,"long SACK wrong",frame,n+90,0);
  }
  for(int n=0;n<=32;n+=4)for(int rev=0;rev<(n?2:1);rev++){
    char frame[180]={1,2};
    int pos=30;
    frame[21]=8;
    if(n){
      if(rev){frame[1]=1;frame[20]=2;frame[21]=n;frame[23+n]=8;}
      else {frame[20]=1;frame[31]=n;}
      pos=32+n;
    }
    memcpy(frame+pos,h,68);
    test(f,SOCK_DGRAM,"linked uTP",frame,pos+68,ismax);
    frame[pos+19]^=1;
    test(f,SOCK_DGRAM,"linked uTP near miss",frame,pos+68,0);
  }
  const char *clients[]={"M4-1-0--","exbc0350","FUTB1234","AZ2500BT"};
  for(int k=0;k<4;k++){
    memcpy(announce+36,clients[k],8);
    test(f,SOCK_DGRAM,"alternate announce",announce,sizeof announce,ismax);
    announce[97]=0;
    test(f,SOCK_DGRAM,"invalid port",announce,sizeof announce,0);
    announce[97]=1;
  }
  const char *query[]={"peer_id=01234567890123456789","key=01234567"};
  const char *target[]={"/announce","/announce.php","/tracker/announce"};
  for(int k=0;k<2;k++)for(int j=0;j<3;j++){
    char msg[256]; snprintf(msg,sizeof msg,"GET %s?%s&info_hash=demo HTTP/1.1\r\n\r\n",target[j],query[k]);
    test(f,SOCK_STREAM,"alternate query",msg,strlen(msg),ismax);
    *strstr(msg,"info_hash")='z';
    test(f,SOCK_STREAM,"alternate query near miss",msg,strlen(msg),0);
  }
  char dns[]="\x41\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01""a\x03""org\x00\x00\x01\x00\x01";
  char stun[20]={0,1,0,0,0x21,0x12,(char)0xa4,0x42};
  char tls[64]={0x16,3,1,0,59,1};char quic[1250]={(char)0xc1,0,0,0,1,8};
  test(f,SOCK_DGRAM,"DNS shape",dns,sizeof dns-1,0);
  test(f,SOCK_DGRAM,"STUN shape",stun,sizeof stun,0);
  test(f,SOCK_STREAM,"TLS shape",tls,sizeof tls,0);
  test(f,SOCK_DGRAM,"QUIC shape",quic,sizeof quic,0);
  for(unsigned j=0;j<20;j++){
    char frame[68];memcpy(frame,h,68);frame[j]^=2;
    test(f,SOCK_STREAM,"similar TCP",frame,sizeof frame,0);
  }

  test(f,SOCK_DGRAM,"other UDP","hello",5,0);
  test(f,SOCK_STREAM,"other TCP","GET / HTTP/1.1\r\n\r\n",18,0);
 }
 printf("Local traffic tests: expected drop=%d, passed %d/%d\n",drop,total-bad,total);
 return bad!=0;
}
