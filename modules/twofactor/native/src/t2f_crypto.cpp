#include "t2f_crypto.h"
#include <oath.h>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#if defined(_WIN32)
# include <windows.h>
# include <bcrypt.h>
#else
# include <fcntl.h>
# include <unistd.h>
# if defined(__linux__)
#  include <sys/random.h>
# endif
#endif

namespace {
std::once_flag oathOnce;
int oathInitResult = -1;
bool initOath() {
    std::call_once(oathOnce, [] { oathInitResult = oath_init(); });
    return oathInitResult == OATH_OK && oath_check_version("2.6.15") != nullptr;
}
int algorithmFlag(unsigned algorithm) {
    switch (algorithm) {
        case T2F_SHA1: return 0;
        case T2F_SHA256: return OATH_TOTP_HMAC_SHA256;
        case T2F_SHA512: return OATH_TOTP_HMAC_SHA512;
        default: return -1;
    }
}
bool decodeSecret(const char* encoded, char** secret, size_t* length) {
    if (!encoded || !secret || !length) return false;
    *secret = nullptr;
    *length = 0;
    return oath_base32_decode(encoded, std::strlen(encoded), secret, length) == OATH_OK
        && *secret != nullptr && *length >= 16;
}
}

extern "C" T2F_API const char* t2f_liboath_version(void) {
    return oath_check_version(nullptr);
}

extern "C" T2F_API int t2f_totp_generate(
    const char* secretBase32, uint64_t unixTime, unsigned period,
    unsigned digits, unsigned algorithm, char* output, size_t outputSize) {
    if (!initOath() || !output || !period || digits < 6 || digits > 8 || outputSize < digits + 1)
        return T2F_INVALID_ARGUMENT;
    const int flags = algorithmFlag(algorithm);
    if (flags < 0) return T2F_INVALID_ARGUMENT;
    char* secret = nullptr;
    size_t secretLength = 0;
    if (!decodeSecret(secretBase32, &secret, &secretLength)) {
        std::free(secret);
        return T2F_INVALID_SECRET;
    }
    const int rc = oath_totp_generate2(secret, secretLength, static_cast<time_t>(unixTime),
        period, 0, digits, flags, output);
    std::memset(secret, 0, secretLength);
    std::free(secret);
    return rc == OATH_OK ? T2F_OK : T2F_CRYPTO_ERROR;
}

extern "C" T2F_API int t2f_totp_validate(
    const char* secretBase32, uint64_t unixTime, unsigned period,
    size_t window, unsigned algorithm, const char* otp,
    uint64_t* matchedCounter, int* windowPosition) {
    if (!initOath() || !otp || !period || std::strlen(otp) < 6 || std::strlen(otp) > 8)
        return T2F_INVALID_ARGUMENT;
    const int flags = algorithmFlag(algorithm);
    if (flags < 0) return T2F_INVALID_ARGUMENT;
    char* secret = nullptr;
    size_t secretLength = 0;
    if (!decodeSecret(secretBase32, &secret, &secretLength)) {
        std::free(secret);
        return T2F_INVALID_SECRET;
    }
    int position = -1;
    uint64_t counter = 0;
    const int rc = oath_totp_validate4(secret, secretLength, static_cast<time_t>(unixTime),
        period, 0, window, &position, &counter, flags, otp);
    std::memset(secret, 0, secretLength);
    std::free(secret);
    if (rc < 0) return rc == OATH_INVALID_OTP ? T2F_INVALID_OTP : T2F_CRYPTO_ERROR;
    if (matchedCounter) *matchedCounter = counter;
    if (windowPosition) *windowPosition = position;
    return T2F_OK;
}

extern "C" T2F_API int t2f_random_bytes(uint8_t* output, size_t length) {
    if (!output && length) return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, output, static_cast<ULONG>(length),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? T2F_OK : T2F_CRYPTO_ERROR;
#elif defined(__linux__)
    size_t done = 0;
    while (done < length) {
        const ssize_t count = getrandom(output + done, length - done, 0);
        if (count <= 0) return T2F_CRYPTO_ERROR;
        done += static_cast<size_t>(count);
    }
    return T2F_OK;
#else
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return T2F_CRYPTO_ERROR;
    size_t done = 0;
    while (done < length) {
        const ssize_t count = read(fd, output + done, length - done);
        if (count <= 0) { close(fd); return T2F_CRYPTO_ERROR; }
        done += static_cast<size_t>(count);
    }
    close(fd);
    return T2F_OK;
#endif
}

extern "C" T2F_API size_t t2f_base32_encode(
    const uint8_t* input, size_t inputLength, char* output, size_t outputSize) {
    if (!initOath() || (!input && inputLength)) return 0;
    char* encoded = nullptr;
    size_t encodedLength = 0;
    if (oath_base32_encode(reinterpret_cast<const char*>(input), inputLength,
        &encoded, &encodedLength) != OATH_OK) return 0;
    const size_t required = encodedLength + 1;
    if (!output || outputSize < required) {
        std::free(encoded);
        return required;
    }
    std::memcpy(output, encoded, required);
    std::free(encoded);
    return encodedLength;
}
