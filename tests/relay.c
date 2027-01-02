/* Disposable isolated loopback test. Fixed local client and echo endpoints. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#define ok(x) do { if ((x)<0) {perror(#x);exit(2);} } while(0)
static int readable(int fd,int ms){
    struct pollfd p={.fd=fd,.events=POLLIN};int r=poll(&p,1,ms);ok(r);
    return r && (p.revents&POLLIN);
}
static struct sockaddr_in local(int port){
    return (struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(port),
        .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
}
static void run_len(int stream,const char *msg,size_t len,int block){
    int sock=stream?SOCK_STREAM:SOCK_DGRAM;
    int a=socket(AF_INET,sock,0),b=socket(AF_INET,sock,0),d=b,one=1;ok(a);ok(b);
    struct sockaddr_in dst=local(18181),entry=local(18180),back={0};
    dst.sin_addr.s_addr=inet_addr("192.0.2.18");
    socklen_t sl=sizeof back;
    ok(setsockopt(b,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one));
    ok(bind(b,(void*)&dst,sizeof dst));
    if(stream)ok(listen(b,1));
    ok(connect(a,(void*)&entry,sizeof entry));ok(send(a,msg,len,0));
    if(stream){
        if(!readable(b,4000)){fprintf(stderr,"no server connection\n");exit(2);}
        d=accept(b,NULL,NULL);ok(d);
    }
    char data[4096]={0};
    if(block){
        if(readable(d,500) && recv(d,data,sizeof data,0)>0){fprintf(stderr,"unexpected delivery\n");exit(3);}
    } else {
        if(!readable(d,5000)){fprintf(stderr,"no forward\n");exit(4);}
        int n=recvfrom(d,data,sizeof data,0,(void*)&back,&sl);ok(n);
        if(n!=(int)len||memcmp(data,msg,n))exit(5);
        if(stream){ok(send(d,data,n,0));}else{ok(sendto(d,data,n,0,(void*)&back,sl));}
        if(!readable(a,5000)){fprintf(stderr,"no reply\n");exit(6);}
        if(recv(a,data,sizeof data,0)!=n || memcmp(data,msg,n))exit(7);
    }
    close(a);close(b);if(d!=b)close(d);
    printf("relay %s %s OK\n",stream?"TCP":"UDP",block?"drop":"pass");fflush(stdout);
}
static void run(int stream,const char *msg,int block){
    run_len(stream,msg,strlen(msg),block);
}
int main(void){
    run(1,"GET / HTTP/1.1\r\nHost: test.invalid\r\n\r\n",0);
    run(0,"control datagram",0);
    run(1,"GET /announce?info_hash=demo HTTP/1.1\r\n\r\n",1);
    run(0,"d1:q9:get_peers1:t2:ab1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:y1:qe",1);
    char syn[20]={0x41,0,0x55,0x11,1,1,1,1,0,0,0,0,0,0,0,0,25,77,0,0};
    run_len(0,syn,sizeof syn,1);
    syn[19]=1;
    run_len(0,syn,sizeof syn,0);
    const char ext[]="\x00\x00\x00\x1a\x14\x00""d1:md11:ut_metadatai2eee";
    run_len(1,ext,sizeof ext-1,1);
    run(1,"GET /announce?event=started&info_hash=demo HTTP/1.1\r\n\r\n",1);
    run(1,"GET /announce?event=started&info_news=demo HTTP/1.1\r\n\r\n",0);
    char metadata[]="\x00\x00\x00\x1b\x14\x03""d8:msg_typei0e5:piecei0ee";
    run_len(1,metadata,sizeof metadata-1,1);
    metadata[5]=0;
    run_len(1,metadata,sizeof metadata-1,0);
    char pex[]="\x00\x00\x00\x1f\x14\x07""d5:added6:1234567:added.f1:Xe";
    run_len(1,pex,sizeof pex-1,1);
    pex[4]=19;
    run_len(1,pex,sizeof pex-1,0);
    run(1,"GET /webseed?info_hash=01234567890123456789&piece=0 HTTP/1.1\r\n\r\n",1);
    run(1,"GET /webseed?info_hash=01234567890123456789&price=0 HTTP/1.1\r\n\r\n",0);
    run(0,"second control",0);
    run(1,"POST /api HTTP/1.1\r\nHost: test.invalid\r\nContent-Length: 0\r\n\r\n",0);
    return 0;
}
