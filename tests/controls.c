/* Synthetic negative corpus. No external traffic or captured user data.
   Loopback-only inside tests/isolated.sh, deterministic across runs. */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/time.h>
static uint32_t state=0x5badb002;
static unsigned char next_byte(void) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return (unsigned char)state;
}
static int check(int family) {
    struct sockaddr_storage sa={0};
    socklen_t slen;
    if(family==AF_INET) {
        struct sockaddr_in *v=(void*)&sa;
        v->sin_family=family; v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        slen=sizeof *v;
    } else {
        struct sockaddr_in6 *v=(void*)&sa;
        v->sin6_family=family; v->sin6_addr=in6addr_loopback;
        slen=sizeof *v;
    }
    int sink=socket(family,SOCK_DGRAM,0), src=socket(family,SOCK_DGRAM,0);
    struct timeval t={.tv_sec=2};
    if(sink<0 || src<0 || bind(sink,(void*)&sa,slen)<0 ||
       getsockname(sink,(void*)&sa,&slen)<0 || connect(src,(void*)&sa,slen)<0 ||
       setsockopt(sink,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t)<0) return 1;
    unsigned char a[1250],b[1250];
    for (unsigned i=0;i<10000;i++){
        int n=(i%3==0)?20:(i%3==1?120:1200);
        for(int j=0;j<n;j++)a[j]=next_byte();
        switch(i%7) {
        case 0: a[0]=0x41; a[1]=0; break; /* non-uTP prefix collision */
        case 1: a[0]=0x01; a[1]=1; break;
        case 2: a[0]=0x40|(a[0]&63); break; /* short header shape */
        case 3: memcpy(a,"\xc1\0\0\0\x01",5); break;
        case 4: memcpy(a,"\x04\0\0\0",4); break;
        case 5: memcpy(a,"\0\x01\0\0\x21\x12\xa4\x42",8); break;
        }
        if(send(src,a,n,0)!=n || recv(sink,b,sizeof b,0)!=n || memcmp(a,b,n)) {
            fprintf(stderr,"UDP control failed family=%d case=%u\n",family,i);
            return 1;
        }
    }
    close(sink);close(src);
    return 0;
}
/* Check representative ports on isolated loopback. A marker sent in the
   reply direction must not trip the outgoing TCP handshake rule. */
static int ports(int family) {
    struct sockaddr_storage sa={0};
    socklen_t slen;
    const int stream_ports[]={25,443,465,587,9999};
    const int udp_ports[]={53,5353,443};
    struct timeval limit={.tv_sec=2};
    const int one=1;
    const char marker[]="\x13""BitTorrent protocol";
    char buf[64]={0};
    for (int i=0;i<8;i++){
        int stream=i<5, port=stream?stream_ports[i]:udp_ports[i-5];
        int type=stream?SOCK_STREAM:SOCK_DGRAM;
        if(family==AF_INET){
            struct sockaddr_in *v=(void*)&sa;
            slen=sizeof *v;v->sin_family=family;v->sin_port=htons(port);
            v->sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        } else {
            struct sockaddr_in6 *v=(void*)&sa;
            slen=sizeof *v;v->sin6_family=family;v->sin6_port=htons(port);
            v->sin6_addr=in6addr_loopback;
        }
        int sink=socket(family,type,0), src=socket(family,type,0);
        if(sink<0||src<0||setsockopt(sink,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one)<0||
           setsockopt(src,SOL_SOCKET,SO_SNDTIMEO,&limit,sizeof limit)<0||
           setsockopt(src,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof limit)<0||
           setsockopt(sink,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof limit)<0||
           bind(sink,(void*)&sa,slen)<0 || (stream && listen(sink,1)<0))return 1;
        int connected=connect(src,(void*)&sa,slen);
        if(port==25){
            if(connected==0)return 1;
        }else if(connected!=0){
            fprintf(stderr,"unexpected connect failure on %d\n",port);
            return 1;
        }else if(stream){
            int peer=accept(sink,NULL,NULL);
            if(peer<0||send(peer,marker,20,0)!=20||recv(src,buf,20,MSG_WAITALL)!=20||
               memcmp(buf,marker,20))return 1;
            close(peer);
        }else{
            unsigned char msg[20]={0x41,0,0x55,0x11,1,1,1,1,0,0,0,0,0,0,0,0,25,77,0,0};
            if(port==443)msg[19]=1;
            if(send(src,msg,20,0)!=20 || recv(sink,buf,sizeof buf,0)!=20 ||
               memcmp(msg,buf,20))return 1;
        }
        close(sink);close(src);
    }
    return 0;
}
int main(void){
    if(ports(AF_INET)||ports(AF_INET6)){fprintf(stderr,"port checks failed\n");return 2;}
    puts("Ports and TCP reply controls 16/16");
    if(check(AF_INET)||check(AF_INET6))return 1;
    puts("Synthetic UDP controls 20000/20000");
    return 0;
}
