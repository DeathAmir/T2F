#pragma once
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
# if defined(T2F_BUILD_DLL)
#  define T2F_API __declspec(dllexport)
# else
#  define T2F_API __declspec(dllimport)
# endif
#else
# define T2F_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif
enum t2f_status { T2F_OK=0, T2F_INVALID_ARGUMENT=-1, T2F_INVALID_SECRET=-2, T2F_INVALID_OTP=-3, T2F_CRYPTO_ERROR=-4 };
enum t2f_algorithm { T2F_SHA1=0, T2F_SHA256=1, T2F_SHA512=2 };
T2F_API const char* t2f_crypto_backend(void);
T2F_API int t2f_totp_generate(const char*,uint64_t,unsigned,unsigned,unsigned,char*,size_t);
/* Caller MUST store last accepted counter and reject counter <= stored value to stop replay. */
T2F_API int t2f_totp_validate(const char*,uint64_t,unsigned,size_t,unsigned,const char*,uint64_t*,int*);
T2F_API int t2f_random_bytes(uint8_t*,size_t);
T2F_API size_t t2f_base32_encode(const uint8_t*,size_t,char*,size_t);
#ifdef __cplusplus
}
#endif
