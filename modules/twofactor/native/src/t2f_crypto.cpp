#include "t2f_crypto.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <mutex>
#if defined(_WIN32)
# include <windows.h>
# include <bcrypt.h>
#else
# include <oath.h>
# include <fcntl.h>
# include <unistd.h>
# if defined(__linux__)
#  include <sys/random.h>
# endif
#endif
namespace {
#if defined(_WIN32)
LPCWSTR algorithmName(unsigned a) {
    switch (a) { case T2F_SHA1: return BCRYPT_SHA1_ALGORITHM; case T2F_SHA256: return BCRYPT_SHA256_ALGORITHM; case T2F_SHA512: return BCRYPT_SHA512_ALGORITHM; default: return nullptr; }
}
bool hmacDigest(const unsigned char* key, ULONG keyLen, const unsigned char* msg, ULONG msgLen, unsigned a, unsigned char* out, ULONG outLen) {
    BCRYPT_ALG_HANDLE alg=nullptr; BCRYPT_HASH_HANDLE hash=nullptr; DWORD objLen=0, hashLen=0, got=0; unsigned char* object=nullptr; bool ok=false;
    if (!algorithmName(a) || BCryptOpenAlgorithmProvider(&alg,algorithmName(a),nullptr,BCRYPT_ALG_HANDLE_HMAC_FLAG)<0) goto done;
    if (BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,(PUCHAR)&objLen,sizeof(objLen),&got,0)<0) goto done;
    if (BCryptGetProperty(alg,BCRYPT_HASH_LENGTH,(PUCHAR)&hashLen,sizeof(hashLen),&got,0)<0 || hashLen>outLen) goto done;
    object=new unsigned char[objLen];
    if (BCryptCreateHash(alg,&hash,object,objLen,const_cast<PUCHAR>(key),keyLen,0)<0) goto done;
    if (BCryptHashData(hash,const_cast<PUCHAR>(msg),msgLen,0)<0) goto done;
    if (BCryptFinishHash(hash,out,hashLen,0)<0) goto done;
    ok=true;
done:
    if(hash) BCryptDestroyHash(hash); if(alg) BCryptCloseAlgorithmProvider(alg,0); delete[] object; return ok;
}
#else
std::once_flag oathOnce;
bool initOath() { static int rc=-1; std::call_once(oathOnce,[]{rc=oath_init();}); return rc==OATH_OK && oath_check_version("2.6.11")!=nullptr; }
int oathFlag(unsigned a) { switch(a){case T2F_SHA1:return 0;case T2F_SHA256:return OATH_TOTP_HMAC_SHA256;case T2F_SHA512:return OATH_TOTP_HMAC_SHA512;default:return -1;} }
bool decodeOath(const char* in,char** out,size_t* n) { return in && oath_base32_decode(in,std::strlen(in),out,n)==OATH_OK && *out && *n>=16; }
#endif
std::vector<unsigned char> decodeBase32(const char* in) {
    static const char* alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; std::vector<unsigned char> out; uint32_t buf=0; unsigned bits=0;
    if(!in)return out;
    for(;*in;++in){if(*in=='='||*in==' '||*in=='-')continue;char c=*in;if(c>='a'&&c<='z')c=char(c-'a'+'A');const char*p=std::strchr(alphabet,c);if(!p)return{};buf=(buf<<5)|unsigned(p-alphabet);bits+=5;if(bits>=8){bits-=8;out.push_back((buf>>bits)&255);}}
    return out;
}
}
extern "C" T2F_API const char* t2f_crypto_backend(void) {
#if defined(_WIN32)
 return "Microsoft CNG (BCrypt)";
#else
 return oath_check_version(nullptr);
#endif
}
extern "C" T2F_API int t2f_totp_generate(const char* secret,uint64_t now,unsigned period,unsigned digits,unsigned algorithm,char* out,size_t cap) {
 if(!secret||!out||!period||digits<6||digits>8||cap<digits+1)return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
 auto key=decodeBase32(secret);if(key.size()<16||!algorithmName(algorithm))return T2F_INVALID_SECRET;
 uint64_t counter=now/period;unsigned char msg[8];for(int i=7;i>=0;--i){msg[i]=static_cast<unsigned char>(counter);counter>>=8;}
 unsigned char mac[64]={};if(!hmacDigest(key.data(),ULONG(key.size()),msg,8,algorithm,mac,sizeof(mac)))return T2F_CRYPTO_ERROR;
 ULONG macLen=algorithm==T2F_SHA1?20:algorithm==T2F_SHA256?32:64;unsigned offset=mac[macLen-1]&15;if(offset+4>macLen)return T2F_CRYPTO_ERROR;
 uint32_t bin=((uint32_t(mac[offset])&127)<<24)|(uint32_t(mac[offset+1])<<16)|(uint32_t(mac[offset+2])<<8)|mac[offset+3],mod=1;for(unsigned i=0;i<digits;++i)mod*=10;bin%=mod;
 for(int i=int(digits)-1;i>=0;--i){out[i]=char('0'+bin%10);bin/=10;}out[digits]='\0';std::fill(key.begin(),key.end(),0);std::fill(mac,mac+sizeof(mac),0);return T2F_OK;
#else
 if(!initOath())return T2F_CRYPTO_ERROR;int flags=oathFlag(algorithm);if(flags<0)return T2F_INVALID_ARGUMENT;
 char* key=nullptr;size_t len=0;if(!decodeOath(secret,&key,&len)){std::free(key);return T2F_INVALID_SECRET;}
 int rc=oath_totp_generate2(key,len,time_t(now),period,0,digits,flags,out);std::memset(key,0,len);std::free(key);return rc==OATH_OK?T2F_OK:T2F_CRYPTO_ERROR;
#endif
}
extern "C" T2F_API int t2f_totp_validate(const char* secret,uint64_t now,unsigned period,size_t window,unsigned algorithm,const char* otp,uint64_t* counterOut,int* posOut) {
 if(!secret||!otp||!period||window>10||std::strlen(otp)<6||std::strlen(otp)>8)return T2F_INVALID_ARGUMENT;
 unsigned digits=unsigned(std::strlen(otp));
#if defined(_WIN32)
 auto key=decodeBase32(secret);if(key.size()<16||!algorithmName(algorithm))return T2F_INVALID_SECRET;uint64_t current=now/period;int64_t w=int64_t(window);
 for(int64_t delta=-w;delta<=w;++delta){if(delta<0&&current<uint64_t(-delta))continue;uint64_t c=delta<0?current-uint64_t(-delta):current+uint64_t(delta);unsigned char msg[8],mac[64]={};uint64_t v=c;for(int i=7;i>=0;--i){msg[i]=static_cast<unsigned char>(v);v>>=8;}
  if(!hmacDigest(key.data(),ULONG(key.size()),msg,8,algorithm,mac,sizeof(mac)))continue;ULONG macLen=algorithm==T2F_SHA1?20:algorithm==T2F_SHA256?32:64;unsigned off=mac[macLen-1]&15;if(off+4>macLen)continue;uint32_t bin=((uint32_t(mac[off])&127)<<24)|(uint32_t(mac[off+1])<<16)|(uint32_t(mac[off+2])<<8)|mac[off+3],mod=1;for(unsigned i=0;i<digits;++i)mod*=10;bin%=mod;char expected[9]={};for(int i=int(digits)-1;i>=0;--i){expected[i]=char('0'+bin%10);bin/=10;}unsigned diff=0;for(unsigned i=0;i<digits;++i)diff|=unsigned(expected[i]^otp[i]);SecureZeroMemory(mac,sizeof(mac));if(diff==0){if(counterOut)*counterOut=c;if(posOut)*posOut=int(delta);SecureZeroMemory(key.data(),key.size());return T2F_OK;}}
 SecureZeroMemory(key.data(),key.size());return T2F_INVALID_OTP;
#else
 if(!initOath())return T2F_CRYPTO_ERROR;int flags=oathFlag(algorithm);if(flags<0)return T2F_INVALID_ARGUMENT;char*key=nullptr;size_t len=0;if(!decodeOath(secret,&key,&len)){std::free(key);return T2F_INVALID_SECRET;}
 int pos=-1;uint64_t ctr=0;int rc=oath_totp_validate4(key,len,time_t(now),period,0,window,&pos,&ctr,flags,otp);std::memset(key,0,len);std::free(key);if(rc<0)return rc==OATH_INVALID_OTP?T2F_INVALID_OTP:T2F_CRYPTO_ERROR;if(counterOut)*counterOut=ctr;if(posOut)*posOut=pos;return T2F_OK;
#endif
}
extern "C" T2F_API int t2f_random_bytes(uint8_t*out,size_t n) {
 if(!out&&n)return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
 return BCryptGenRandom(nullptr,out,ULONG(n),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0?T2F_OK:T2F_CRYPTO_ERROR;
#elif defined(__linux__)
 size_t done=0;while(done<n){ssize_t r=getrandom(out+done,n-done,0);if(r<=0)return T2F_CRYPTO_ERROR;done+=size_t(r);}return T2F_OK;
#else
 int fd=open("/dev/urandom",O_RDONLY);if(fd<0)return T2F_CRYPTO_ERROR;size_t done=0;while(done<n){ssize_t r=read(fd,out+done,n-done);if(r<=0){close(fd);return T2F_CRYPTO_ERROR;}done+=size_t(r);}close(fd);return T2F_OK;
#endif
}
extern "C" T2F_API size_t t2f_base32_encode(const uint8_t*in,size_t n,char*out,size_t cap) {
 if((!in&&n)||!out)return 0;
#if !defined(_WIN32)
 if(!initOath())return 0;char*enc=nullptr;size_t len=0;if(oath_base32_encode(reinterpret_cast<const char*>(in),n,&enc,&len)!=OATH_OK)return 0;size_t need=len+1;if(cap<need){std::free(enc);return need;}std::memcpy(out,enc,need);std::free(enc);return len;
#else
 const char*A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";size_t need=(n*8+4)/5;if(cap<need+1)return need+1;uint32_t buf=0;unsigned bits=0;size_t j=0;for(size_t i=0;i<n;++i){buf=(buf<<8)|in[i];bits+=8;while(bits>=5){bits-=5;out[j++]=A[(buf>>bits)&31];}}if(bits)out[j++]=A[(buf<<(5-bits))&31];out[j]='\0';return j;
#endif
}
