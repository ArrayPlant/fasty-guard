#include <sys/time.h>
#include <netinet/tcp.h>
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
 int got= result>0 && (p.revents&POLLIN);
 if(got==blocked || (type==SOCK_DGRAM && blocked && n>=0)){
   bad++;
   printf("FAIL %s v%d got=%d block=%d send=%d\n",label,fam==AF_INET?4:6,got,blocked,n);
 }
 total++;
 if(r!=srv)close(r);
 close(srv);close(c);
}

/* Loopback only. Read the complete first write before sending the second.
   A successful TCP send alone does not imply delivery through netfilter. */
static int split_connect(int family, int listener, const struct sockaddr *addr,
                         socklen_t len, int *receiver) {
    const int one = 1;
    const struct timeval limit = {.tv_sec = 2};
    int fd = socket(family, SOCK_STREAM, 0);
    ok(fd);
    ok(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit));
    ok(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
    ok(connect(fd, addr, len));
    *receiver = accept(listener, NULL, NULL);
    ok(*receiver);
    ok(setsockopt(*receiver, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
    return fd;
}

static int split_exchange(int client, int receiver, const char *data,
                          size_t len, int expect_drop) {
    char copy[68];
    ssize_t n = send(client, data, len, MSG_NOSIGNAL);
    if (n < 0 && errno != EPERM) { perror("split send"); exit(2); }
    if (n != (ssize_t)len && !(n < 0 && expect_drop)) return 0;
    if (expect_drop) {
        struct pollfd p = {.fd = receiver, .events = POLLIN};
        int ready = poll(&p, 1, 80);
        ok(ready);
        return ready == 0;
    }
    n = recv(receiver, copy, len, MSG_WAITALL);
    return n == (ssize_t)len && !memcmp(copy, data, len);
}

static void split_checks(int family, int ismax) {
    struct sockaddr_storage ss = {0};
    struct sockaddr *addr = (void *)&ss;
    socklen_t len;
    if (family == AF_INET) {
        struct sockaddr_in *v4 = (void *)&ss;
        v4->sin_family = family;
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof *v4;
    } else {
        struct sockaddr_in6 *v6 = (void *)&ss;
        v6->sin6_family = family;
        v6->sin6_addr = in6addr_loopback;
        len = sizeof *v6;
    }
    const struct timeval limit = {.tv_sec = 2};
    int listener = socket(family, SOCK_STREAM, 0);
    ok(listener);
    ok(setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
    ok(bind(listener, addr, len));
    ok(getsockname(listener, addr, &len));
    ok(listen(listener, 4));
    enum { EXACT, BAD_PREFIX, BAD_SUFFIX, OTHER_FLOW };
    const char *labels[] = {"exact", "mutated prefix", "mutated suffix", "other flow"};
    for (int k = 1; k < 20; ++k) {
        for (int variant = EXACT; variant <= OTHER_FLOW; ++variant) {
            char msg[68] = "\x13" "BitTorrent protocol";
            msg[25] = 0x10;
            msg[27] = 0x05;
            memset(msg + 28, 'h', 20);
            memset(msg + 48, 'p', 20);
            if (variant == BAD_PREFIX) msg[k-1] ^= 1;
            if (variant == BAD_SUFFIX) msg[k] ^= 1;
            int rx, other_rx = -1, other = -1;
            int tx = split_connect(family, listener, addr, len, &rx);
            int first = split_exchange(tx, rx, msg, k, 0);
            /* Keep the marked flow open. Only the source port changes. */
            if (variant == OTHER_FLOW)
                other = split_connect(family, listener, addr, len, &other_rx);
            int drop = ismax && variant == EXACT;
            int second = first && split_exchange(other < 0 ? tx : other,
                other < 0 ? rx : other_rx, msg + k, sizeof msg - k, drop);
            if (!second) {
                ++bad;
                printf("FAIL split v%d k=%d %s prefix_ok=%d expected_drop=%d\n",
                       family == AF_INET ? 4 : 6, k, labels[variant], first, drop);
            }
            ++total;
            if (other >= 0) { close(other_rx); close(other); }
            close(rx);
            close(tx);
        }
    }
    if (ismax && family == AF_INET) {
        /* Confirmed split must survive TCP retry at ~6.3 s. A lone prefix
           on another flow should be forgotten after the initial window. */
        char msg[68] = "\x13" "BitTorrent protocol";
        int rx1, rx2;
        int tx1 = split_connect(family, listener, addr, len, &rx1);
        int tx2 = split_connect(family, listener, addr, len, &rx2);
        int valid = split_exchange(tx1,rx1,msg,10,0) &&
                    split_exchange(tx2,rx2,msg,10,0) &&
                    split_exchange(tx1,rx1,msg+10,sizeof msg-10,1);
        struct pollfd poller = {.fd=rx1, .events=POLLIN};
        int quiet = poll(&poller, 1, 8500) == 0;
        int expired = split_exchange(tx2,rx2,msg+10,sizeof msg-10,0);
        if (!valid || !quiet || !expired) {
            printf("FAIL retry valid=%d quiet=%d expired=%d\n",valid,quiet,expired);
            ++bad;
        }
        ++total;
        close(rx1);close(rx2);close(tx1);close(tx2);
    }
    close(listener);
}

/* Negative controls mutate just one discriminating field, on both families. */
static void extra_checks(int f, int ismax) {
    unsigned char syn[20]={0x41,0,0x55,0x11,1,1,1,1,0,0,0,0,0,0,0,0,25,77,0,0};
    for(int k=0;k<2;k++){
        syn[13]=k?0x10:0;
        test(f,SOCK_DGRAM,"uTP client SYN",(char*)syn,20,ismax);
        const int indexes[]={0,1,8,11,14,18,19};
        for(size_t i=0;i<sizeof indexes/sizeof indexes[0];i++){
            int idx=indexes[i];syn[idx]^=1;
            test(f,SOCK_DGRAM,"near SYN",(char*)syn,20,0);
            syn[idx]^=1;
        }
        test(f,SOCK_DGRAM,"short SYN",(char*)syn,19,0);
        unsigned char stamp[4];memcpy(stamp,syn+4,4);memset(syn+4,0,4);
        test(f,SOCK_DGRAM,"no clock",(char*)syn,20,0);
        memcpy(syn+4,stamp,4);
    }
    const char *attrs[]={"d12:complete_agoi1e1:mdee","d1:md11:ut_metadatai2eee",
        "d1:md6:ut_pexi1e11:ut_metadatai3eee","d1:md11:lt_donthavei4eee",
        "d1:md11:upload_onlyi3eee","d1:md12:ut_holepunchi4eee"};
    for(int i=0;i<6;i++)for(int u=0;u<2;u++){
        char packet[200]={1};
        int off=u?20:0, type=u?SOCK_DGRAM:SOCK_STREAM;
        size_t msg=strlen(attrs[i]);
        memset(packet+off,0,6);packet[off+3]=(char)(msg+2);packet[off+4]=20;
        memcpy(packet+off+6,attrs[i],msg);
        test(f,type,"BEP10",packet,off+6+msg,ismax);
        packet[off+5]=1;
        test(f,type,"BEP10 other ID",packet,off+6+msg,0);
        packet[off+5]=0;packet[off+12]^=1;
        test(f,type,"not a BEP10 key",packet,off+6+msg,0);
    }
    char a[98]={0};
    a[2]=33;a[11]=1;a[14]=2;a[16]='A';a[36]='Z';a[97]=40;memset(a+92,255,4);
    test(f,SOCK_DGRAM,"anonymous announce",a,sizeof a,ismax);
    const int indexes[]={2,11,14,16,36,56,64,72,80,84,92,97};
    for(size_t i=0;i<sizeof indexes/sizeof indexes[0];i++){
        const int idx=indexes[i]; char old=a[idx]; a[idx]=old?0:1;
        char label[64];snprintf(label,sizeof label,"announce near miss index=%d",idx);
        test(f,SOCK_DGRAM,label,a,sizeof a,0);a[idx]=old;
    }
    const int sizes[]={16,20,24,32,40,64};
    const char *paths[]={"announce","scrape","announce.php","scrape.php","tracker/announce"};
    const char *opts[]={"compact=1","compact=0","no_peer_id=1","event=started"};
    for(int p=0;p<5;p++)for(int i=0;i<10;i++){
        char req[200];
        if(i<6) {
            if(p==4)continue;
            snprintf(req,sizeof req,"GET /%0*d/%s?info_hash=demo HTTP/1.1\r\n\r\n",sizes[i],1,paths[p]);
        } else {
            if(p==1||p==3)continue;
            snprintf(req,sizeof req,"GET /%s?%s&info_hash=demo HTTP/1.1\r\n\r\n",paths[p],opts[i-6]);
        }
        test(f,SOCK_STREAM,"private tracker",req,strlen(req),ismax);
        *strstr(req,"info_hash")='z';
        test(f,SOCK_STREAM,"ordinary GET",req,strlen(req),0);
    }
}

static void udp28_checks(int f,int ismax) {
    char p[200]={0};
    p[2]=33;p[11]=1;p[14]=2;p[16]='A';p[36]='Z';p[97]=40;p[95]=50;p[98]=2;
    const char *path[]={"/announce","/announce.php","/announce/","/tracker/announce","/bt/announce"};
    for (int i=0;i<5;i++) {
        int n=(int)strlen(path[i]);p[99]=(char)n;memcpy(p+100,path[i],n);
        test(f,SOCK_DGRAM,"BEP41 URLData",p,100+n,ismax);
        const int indexes[]={2,11,14,16,36,97,98,99,100};
        for (size_t j=0;j<sizeof indexes/sizeof indexes[0];j++) {
            int k=indexes[j];char old=p[k];p[k]=0;
            test(f,SOCK_DGRAM,"invalid URLData",p,100+n,0);
            p[k]=old;
        }
        test(f,SOCK_DGRAM,"truncated URLData",p,99+n,0);
        p[83]=7;test(f,SOCK_DGRAM,"invalid URLData event",p,100+n,0);p[83]=0;
    }
    const char *head[]={"d","d2:ip6:123456","d2:ip18:123456789012345678"};
    const char *fields[]={"5:nodes26:12345678901234567890123456","6:nodes638:12345678901234567890123456789012345678","6:valuesl6:123456e","6:valuesl18:123456789012345678e"};
    for (int i=0;i<3;i++)for (int j=0;j<4;j++) {
        int n=snprintf(p,sizeof p,"%s1:rd2:id20:12345678901234567890%se1:t2:ab1:y1:re",head[i],fields[j]);
        test(f,SOCK_DGRAM,"compact DHT response",p,n,ismax);
        int k=(int)strlen(head[i]);p[k+2]='u';
        test(f,SOCK_DGRAM,"ordinary bencode",p,n,0);
        p[k+2]='r';p[k+33]='x';test(f,SOCK_DGRAM,"unrelated key",p,n,0);
    }
}

/* Synthetic extension messages on both original TCP and uTP DATA. */
static void peer28(int f,int ismax,const char *label,const char *msg,int id){
    for(int u=0;u<=1;u++){
        char packet[512]={1};
        int start=u?20:0,type=u?SOCK_DGRAM:SOCK_STREAM;
        size_t len=strlen(msg);
        uint32_t size=htonl(len+2);
        memcpy(packet+start,&size,4);
        packet[start+4]=20;packet[start+5]=(char)id;
        memcpy(packet+start+6,msg,len);
        test(f,type,label,packet,start+6+len,ismax);
        int fields[]={1,4,5,6,9};
        for(size_t j=0;j<sizeof fields/sizeof fields[0];j++){
            int k=start+fields[j];char save=packet[k];
            packet[k]=fields[j]==5?!id:(save^1);
            test(f,type,"other peer framing",packet,start+6+len,0);
            packet[k]=save;
        }
    }
}
static void peer28_checks(int f,int ismax){
    char msg[512];
    const char *pieces[]={"0","19","479","1234"};
    for(int i=0;i<4;i++){
        for(int method=0;method<3;method++){
            snprintf(msg,sizeof msg,"d8:msg_typei%de5:piecei%se%s",method,pieces[i],
                     method==1?"10:total_sizei999999eeexample":"e");
            peer28(f,ismax,"BEP9",msg,i+1);
            *strstr(msg,"piece")='x';
            peer28(f,0,"other bencode",msg,2);
        }
    }
    peer28(f,ismax,"extended handshake","d1:ei0e1:md6:ut_pexi1eee",0);
    peer28(f,ismax,"extended handshake","d1:ei1e1:md11:ut_metadatai2eee",0);
    peer28(f,0,"metadata type","d8:msg_typei3e5:piecei0ee",1);
    peer28(f,0,"invalid index","d8:msg_typei2e5:pieceiXee",1);
    for(int flavor=0;flavor<3;flavor++){
        int stride=flavor?18:6;
        for(int n=1;n<=(flavor?7:24);n++){
            if(!flavor && n>12 && n%4)continue;
            int k=snprintf(msg,sizeof msg,"%s%d:%0*d%s%d:%0*de",
                flavor==0?"d5:added":flavor==1?"d6:added6":"d5:added0:7:added.f0:6:added6",
                stride*n,stride*n,0,flavor?"8:added6.f":"7:added.f",n,n,0);
            if(k<1 || k>=(int)sizeof msg) exit(3);
            peer28(f,ismax,"BEP11",msg,7);
            msg[k-n-2]='x';
            test(f,SOCK_STREAM,"PEX without framing",msg,k,0);
            peer28(f,0,"bad PEX flags",msg,7);
        }
    }
    for(int i=0;i<2;i++){
        for(int n=20;n<=60;n+=2){
            char hash[61];int escaped=(n-20)/2;
            for(int j=0;j<escaped;j++)memcpy(hash+j*3,"%20",3);
            memset(hash+escaped*3,'a',20-escaped);hash[n]=0;
            int k=snprintf(msg,sizeof msg,"GET /%s?info_hash=%s&piece=2&ranges=0-99 HTTP/1.1\r\n\r\n",
                         i?"webseed":"seed.php",hash);
            test(f,SOCK_STREAM,"BEP17",msg,k,ismax);
            strstr(msg,"&piece=")[7]='?';
            test(f,SOCK_STREAM,"bad piece",msg,k,0);
            strstr(msg,"&piece=")[7]='2';msg[5]='x';
            test(f,SOCK_STREAM,"unrelated endpoint",msg,k,0);
        }
    }
}

/* Each negative keeps the same offset as a tracker marker. It falls inside
   a different URL field, a header, or a query string. No DNS. */
static void http_token_checks(int f,int ismax) {
    const char *headers[]={
        "GET / HTTP/1.1\r\nHost: example.test\r\nReferer: /scrape?info_hash=demo\r\n\r\n",
        "GET /home HTTP/1.1\r\nReferer: /scrape?info_hash=demo\r\nHost: example.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: abcd\r\nReferer: /announce?info_hash=demo\r\n\r\n",
        "GET /search?next=abcd/announce?info_hash=x HTTP/1.1\r\nHost: example.test\r\n\r\n"
    };
    const int widths[]={40,24,32,16};
    for(size_t i=0;i<sizeof headers/sizeof headers[0];i++){
        const char *p=strstr(headers[i],i<2?"/scrape?":"/announce?");
        if(!p||p-(headers[i]+5)!=widths[i]){fprintf(stderr,"bad header fixture %zu\n",i);exit(2);}
        char label[80];snprintf(label,sizeof label,"GET header/redirect %zu",i);
        test(f,SOCK_STREAM,label,headers[i],strlen(headers[i]),0);
    }
    const char token[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const char *endpoints[]={"announce","scrape","announce.php","scrape.php"};
    const int lengths[]={16,20,24,32,40,64};
    char req[256],label[80];
    for(size_t i=0;i<sizeof lengths/sizeof lengths[0];i++) {
        int n=lengths[i];
        const char *path=endpoints[i%4];
        if(n==32)path="announce"; /* http_path, other sizes use http_private */
        snprintf(req,sizeof req,"GET /%.*s/%s?info_hash=01234567890123456789 HTTP/1.1\r\nHost: example.test\r\n\r\n",n,token,path);
        snprintf(label,sizeof label,"GET genuine path n=%d",n);
        test(f,SOCK_STREAM,label,req,strlen(req),ismax);
        snprintf(req,sizeof req,"GET /search?next=%.*s/%s?info_hash=01234567890123456789 HTTP/1.1\r\nHost: example.test\r\n\r\n",n-12,token,path);
        snprintf(label,sizeof label,"GET nested URL n=%d",n);
        test(f,SOCK_STREAM,label,req,strlen(req),0);
    }
    const char *seeds[]={"webseed","seed.php"};
    for (size_t i=0;i<2;i++){
        snprintf(req,sizeof req,"GET /%s?info_hash=0123456789012&next=1&piece=2 HTTP/1.1\r\n\r\n",seeds[i]);
        test(f,SOCK_STREAM,"web seed crossed key",req,strlen(req),0);
        snprintf(req,sizeof req,"GET /%s?info_hash=xx HTTP/1.1\r\nX-Ref: &piece=2 HTTP/1.1\r\n\r\n",seeds[i]);
        test(f,SOCK_STREAM,"web seed crossed header",req,strlen(req),0);
    }
    const char *fields[]={"passkey","key","peer_id"};
    const int widths_q[]={32,8,20};
    for(int k=0;k<3;k++){
        int n=widths_q[k];
        snprintf(req,sizeof req,"GET /announce?%s=%.*s&info_hash=01234567890123456789 HTTP/1.1\r\nHost: example.test\r\n\r\n",fields[k],n,token);
        snprintf(label,sizeof label,"GET genuine %s",fields[k]);
        test(f,SOCK_STREAM,label,req,strlen(req),ismax);
        snprintf(req,sizeof req,"GET /announce?%s=%.*s&next=1&info_hash=01234567890123456789 HTTP/1.1\r\nHost: example.test\r\n\r\n",fields[k],n-7,token);
        snprintf(label,sizeof label,"GET field boundary %s",fields[k]);
        test(f,SOCK_STREAM,label,req,strlen(req),0);
        if(n>=20){
            snprintf(req,sizeof req,"GET /announce?%s=%.*s HTTP/1.1\r\nX-Ref: &info_hash=demo\r\nHost: example.test\r\n\r\n",fields[k],n-18,token);
            const char *value=strchr(req,'=')+1;
            const char *p=strstr(req,"&info_hash");
            if(!p||p-value!=n){fprintf(stderr,"bad field fixture %s\n",fields[k]);exit(2);}
            snprintf(label,sizeof label,"GET header crossing %s",fields[k]);
            test(f,SOCK_STREAM,label,req,strlen(req),0);
        }
    }
}

int main(int argc,char **argv){
 int focused=argc==4 && !strcmp(argv[3],"http-only");
 if(argc!=3 && !focused)return 2;
 int drop=atoi(argv[1]); int ismax=atoi(argv[2]);
 char udp[]="d1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:q9:get_peers1:t2:ab1:y1:qe";
 char tr[]="\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x01\x02\x03\x04";
 char h[68]="\x13" "BitTorrent protocol";
 for(int i=0;i<2;i++){
  int f=i?AF_INET6:AF_INET;
  http_token_checks(f,ismax);
  if(focused)continue;
  split_checks(f,ismax);
  extra_checks(f,ismax);
  udp28_checks(f,ismax);
  peer28_checks(f,ismax);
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
