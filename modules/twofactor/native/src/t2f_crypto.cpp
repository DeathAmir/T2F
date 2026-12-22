#include "t2f_crypto.h"
#include <array>
#include <vector>
#include <cstring>
#include <string>
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif
namespace {
uint32_t R(uint32_t x,unsigned n){return (x<<n)|(x>>(32-n));}
std::array<uint8_t,20> sha1(const uint8_t* p,size_t n){
 uint64_t z=uint64_t(n)*8;size_t len=((n+9+63)/64)*64;std::vector<uint8_t>b(len);if(n)memcpy(b.data(),p,n);b[n]=128;for(int i=0;i<8;i++)b[len-1-i]=uint8_t(z>>(8*i));
 uint32_t h[5]={0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0};
 for(size_t q=0;q<len;q+=64){uint32_t w[80];for(int i=0;i<16;i++){size_t j=q+i*4;w[i]=(uint32_t(b[j])<<24)|(uint32_t(b[j+1])<<16)|(uint32_t(b[j+2])<<8)|b[j+3];}for(int i=16;i<80;i++)w[i]=R(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
 uint32_t a=h[0],c=h[2],d=h[3],e=h[4],bb=h[1];for(int i=0;i<80;i++){uint32_t f,k;if(i<20){f=(bb&c)|(~bb&d);k=0x5A827999;}else if(i<40){f=bb^c^d;k=0x6ED9EBA1;}else if(i<60){f=(bb&c)|(bb&d)|(c&d);k=0x8F1BBCDC;}else{f=bb^c^d;k=0xCA62C1D6;}uint32_t t=R(a,5)+f+e+k+w[i];e=d;d=c;c=R(bb,30);bb=a;a=t;}h[0]+=a;h[1]+=bb;h[2]+=c;h[3]+=d;h[4]+=e;}
 std::array<uint8_t,20>o{};for(int i=0;i<5;i++)for(int j=0;j<4;j++)o[i*4+j]=uint8_t(h[i]>>(24-8*j));return o;
}
std::vector<uint8_t> b32(const char*s){const char*A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";std::vector<uint8_t>o;uint32_t v=0;int bits=0;for(;*s;s++){if(*s=='='||*s=='-'||*s==' ')continue;char c=*s;if(c>='a'&&c<='z')c-=32;const char*p=strchr(A,c);if(!p)return{};v=(v<<5)|uint32_t(p-A);bits+=5;if(bits>=8){bits-=8;o.push_back(uint8_t(v>>bits));}}return o;}
std::array<uint8_t,20> hm(const std::vector<uint8_t>&k,const uint8_t*m){uint8_t key[64]={};if(k.size()>64){auto d=sha1(k.data(),k.size());memcpy(key,d.data(),20);}else if(!k.empty())memcpy(key,k.data(),k.size());std::vector<uint8_t>x(64),y(64);for(int i=0;i<64;i++){x[i]=key[i]^0x36;y[i]=key[i]^0x5c;}x.insert(x.end(),m,m+8);auto d=sha1(x.data(),x.size());y.insert(y.end(),d.begin(),d.end());return sha1(y.data(),y.size());}
}
extern "C" T2F_API int t2f_totp_sha1(const char*s,uint64_t t,unsigned period,unsigned digits,char*out,size_t cap){if(!s||!out||!period||digits<6||digits>8||cap<digits+1)return 0;auto k=b32(s);if(k.empty())return 0;uint64_t c=t/period;uint8_t m[8];for(int i=7;i>=0;i--){m[i]=uint8_t(c);c>>=8;}auto h=hm(k,m);unsigned o=h[19]&15;uint32_t v=((uint32_t(h[o])&127)<<24)|(uint32_t(h[o+1])<<16)|(uint32_t(h[o+2])<<8)|h[o+3],mod=1;for(unsigned i=0;i<digits;i++)mod*=10;v%=mod;for(int i=int(digits)-1;i>=0;i--){out[i]=char('0'+v%10);v/=10;}out[digits]=0;return 1;}
extern "C" T2F_API int t2f_random_bytes(uint8_t*out,size_t n){if(!out&&n)return 0;
#if defined(_WIN32)
 return BCryptGenRandom(nullptr,out,ULONG(n),BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0;
#elif defined(__linux__)
 size_t d=0;while(d<n){ssize_t r=getrandom(out+d,n-d,0);if(r<=0)return 0;d+=size_t(r);}return 1;
#else
 int f=open("/dev/urandom",O_RDONLY);if(f<0)return 0;size_t d=0;while(d<n){ssize_t r=read(f,out+d,n-d);if(r<=0){close(f);return 0;}d+=size_t(r);}close(f);return 1;
#endif
}
extern "C" T2F_API size_t t2f_base32_encode(const uint8_t*in,size_t n,char*out,size_t cap){if((!in&&n)||!out)return 0;const char*A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";size_t need=(n*8+4)/5;if(cap<need+1)return need;uint32_t v=0;int bits=0;size_t j=0;for(size_t i=0;i<n;i++){v=(v<<8)|in[i];bits+=8;while(bits>=5){bits-=5;out[j++]=A[(v>>bits)&31];}}if(bits)out[j++]=A[(v<<(5-bits))&31];out[j]=0;return j;}
