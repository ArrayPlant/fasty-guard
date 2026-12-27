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
int main(void){
    if(check(AF_INET)||check(AF_INET6))return 1;
    puts("Synthetic UDP controls 20000/20000");
    return 0;
}
