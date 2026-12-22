#pragma once
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#define T2F_API __declspec(dllexport)
#else
#define T2F_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif
T2F_API int t2f_totp_sha1(const char*,uint64_t,unsigned,unsigned,char*,size_t);
T2F_API int t2f_random_bytes(uint8_t*,size_t);
T2F_API size_t t2f_base32_encode(const uint8_t*,size_t,char*,size_t);
#ifdef __cplusplus
}
#endif
