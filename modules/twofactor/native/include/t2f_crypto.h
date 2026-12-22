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
T2F_API const char* t2f_liboath_version(void);
T2F_API int t2f_totp_generate(const char* secret_base32, uint64_t unix_time,
    unsigned period, unsigned digits, unsigned algorithm, char* output, size_t output_size);
/* On success returns matched moving counter and relative window position.
   Persist the greatest accepted counter per account and reject counter <= stored
   value to prevent reuse of the same TOTP within its validity window. */
T2F_API int t2f_totp_validate(const char* secret_base32, uint64_t unix_time,
    unsigned period, size_t window, unsigned algorithm, const char* otp,
    uint64_t* matched_counter, int* window_position);
T2F_API int t2f_random_bytes(uint8_t* output, size_t length);
T2F_API size_t t2f_base32_encode(const uint8_t* input, size_t input_length,
    char* output, size_t output_size);
#ifdef __cplusplus
}
#endif
