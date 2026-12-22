#include "t2f_crypto.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>
int main() {
    // RFC 6238 Appendix B, SHA-1 test vector: secret "12345678901234567890", T=59.
    const char* secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    char otp[9] = {};
    if (t2f_totp_generate(secret, 59, 30, 8, T2F_SHA1, otp, sizeof(otp)) != T2F_OK) return 1;
    if (std::strcmp(otp, "94287082") != 0) {
        std::fprintf(stderr, "RFC6238 SHA1 vector mismatch: %s\n", otp);
        return 2;
    }
    uint64_t counter = 0;
    int position = 99;
    if (t2f_totp_validate(secret, 59, 30, 0, T2F_SHA1, otp, &counter, &position) != T2F_OK) return 3;
    if (counter != 1 || position != 0) return 4;
    if (t2f_totp_validate(secret, 59, 30, 0, T2F_SHA1, "00000000", nullptr, nullptr) != T2F_INVALID_OTP) return 5;

    // Exercise both additional digest choices with deterministic generation/validation.
    for (unsigned alg : {T2F_SHA256, T2F_SHA512}) {
        if (t2f_totp_generate(secret, 1234567890, 30, 6, alg, otp, sizeof(otp)) != T2F_OK) return 6;
        if (t2f_totp_validate(secret, 1234567890, 30, 0, alg, otp, nullptr, nullptr) != T2F_OK) return 7;
    }
    unsigned char random[32] = {};
    if (t2f_random_bytes(random, sizeof(random)) != T2F_OK) return 8;
    bool any = false; for (unsigned char b : random) any |= b != 0;
    if (!any) return 9;
    std::printf("T2F smoke tests passed; backend=%s\n", t2f_crypto_backend());
    return 0;
}
