#include "t2f_crypto.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>
#if defined(_WIN32)
# include <windows.h>
# include <bcrypt.h>
#else
# include <oath.h>
# include <cstdlib>
# include <mutex>
# include <fcntl.h>
# include <unistd.h>
# if defined(__linux__)
#  include <sys/random.h>
# endif
#endif

namespace {
const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
std::vector<uint8_t> decode32(const char* text) {
    std::vector<uint8_t> out;
    uint32_t buffer = 0;
    unsigned bits = 0;
    if (!text) return out;
    for (; *text; ++text) {
        if (*text == '=' || *text == ' ' || *text == '-') continue;
        char c = *text;
        if (c >= 'a' && c <= 'z') c = char(c - 'a' + 'A');
        const char* p = std::strchr(alphabet, c);
        if (!p) return {};
        buffer = (buffer << 5) | uint32_t(p - alphabet);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t(buffer >> bits));
        }
    }
    return out;
}
#if defined(_WIN32)
LPCWSTR algorithmName(unsigned algorithm) {
    switch (algorithm) {
        case T2F_SHA1: return BCRYPT_SHA1_ALGORITHM;
        case T2F_SHA256: return BCRYPT_SHA256_ALGORITHM;
        case T2F_SHA512: return BCRYPT_SHA512_ALGORITHM;
        default: return nullptr;
    }
}
bool hmacDigest(const std::vector<uint8_t>& key, const uint8_t* message,
                ULONG messageLength, unsigned algorithm, std::vector<uint8_t>& digest) {
    LPCWSTR name = algorithmName(algorithm);
    if (!name) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0, hashLength = 0, got = 0;
    std::vector<uint8_t> object;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, name, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) goto done;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
                         sizeof(objectLength), &got, 0) < 0) goto done;
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLength),
                         sizeof(hashLength), &got, 0) < 0) goto done;
    object.resize(objectLength);
    digest.resize(hashLength);
    if (BCryptCreateHash(alg, &hash, object.data(), objectLength,
                         const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0) < 0) goto done;
    if (BCryptHashData(hash, const_cast<PUCHAR>(message), messageLength, 0) < 0) goto done;
    if (BCryptFinishHash(hash, digest.data(), hashLength, 0) < 0) goto done;
    ok = true;
done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) { std::fill(digest.begin(), digest.end(), 0); digest.clear(); }
    return ok;
}
#else
std::once_flag oathOnce;
bool initOath() {
    static int result = -1;
    std::call_once(oathOnce, [] { result = oath_init(); });
    return result == OATH_OK && oath_check_version("2.6.15") != nullptr;
}
int oathFlag(unsigned a) {
    switch (a) {
        case T2F_SHA1: return 0;
        case T2F_SHA256: return OATH_TOTP_HMAC_SHA256;
        case T2F_SHA512: return OATH_TOTP_HMAC_SHA512;
        default: return -1;
    }
}
bool decodeOath(const char* encoded, char** secret, size_t* length) {
    return encoded && oath_base32_decode(encoded, std::strlen(encoded), secret, length) == OATH_OK
        && *secret && *length >= 16;
}
#endif
}
extern "C" T2F_API const char* t2f_crypto_backend(void) {
#if defined(_WIN32)
    return "Microsoft CNG (BCrypt)";
#else
    return oath_check_version(nullptr);
#endif
}
extern "C" T2F_API int t2f_totp_generate(const char* encoded, uint64_t unixTime,
    unsigned period, unsigned digits, unsigned algorithm, char* output, size_t outputSize) {
    if (!encoded || !output || !period || digits < 6 || digits > 8 || outputSize < digits + 1)
        return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
    auto key = decode32(encoded);
    if (key.size() < 16 || algorithmName(algorithm) == nullptr) return T2F_INVALID_SECRET;
    uint64_t counter = unixTime / period;
    uint8_t msg[8];
    for (int i = 7; i >= 0; --i) { msg[i] = uint8_t(counter); counter >>= 8; }
    std::vector<uint8_t> mac;
    if (!hmacDigest(key, msg, sizeof(msg), algorithm, mac) || mac.size() < 20) return T2F_CRYPTO_ERROR;
    const size_t offset = mac.back() & 0x0f;
    if (offset + 4 > mac.size()) return T2F_CRYPTO_ERROR;
    uint32_t binary = ((uint32_t(mac[offset]) & 0x7f) << 24) |
        (uint32_t(mac[offset+1]) << 16) | (uint32_t(mac[offset+2]) << 8) | mac[offset+3];
    uint32_t mod = 1;
    for (unsigned i=0; i<digits; ++i) mod *= 10;
    binary %= mod;
    for (int i=int(digits)-1; i>=0; --i) { output[i] = char('0' + binary % 10); binary /= 10; }
    output[digits] = '\0';
    std::fill(key.begin(), key.end(), 0);
    std::fill(mac.begin(), mac.end(), 0);
    return T2F_OK;
#else
    if (!initOath()) return T2F_CRYPTO_ERROR;
    const int flags = oathFlag(algorithm);
    if (flags < 0) return T2F_INVALID_ARGUMENT;
    char* secret = nullptr; size_t length = 0;
    if (!decodeOath(encoded, &secret, &length)) { std::free(secret); return T2F_INVALID_SECRET; }
    const int rc = oath_totp_generate2(secret, length, static_cast<time_t>(unixTime),
        period, 0, digits, flags, output);
    std::memset(secret, 0, length); std::free(secret);
    return rc == OATH_OK ? T2F_OK : T2F_CRYPTO_ERROR;
#endif
}
extern "C" T2F_API int t2f_totp_validate(const char* encoded, uint64_t unixTime,
    unsigned period, size_t window, unsigned algorithm, const char* otp,
    uint64_t* matchedCounter, int* windowPosition) {
    if (!encoded || !otp || !period || std::strlen(otp) < 6 || std::strlen(otp) > 8)
        return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
    auto key = decode32(encoded);
    if (key.size() < 16 || algorithmName(algorithm) == nullptr) return T2F_INVALID_SECRET;
    const uint64_t current = unixTime / period;
    const int64_t w = static_cast<int64_t>(window);
    for (int64_t delta = -w; delta <= w; ++delta) {
        if (delta < 0 && current < uint64_t(-delta)) continue;
        const uint64_t counter = delta < 0 ? current - uint64_t(-delta) : current + uint64_t(delta);
        uint8_t msg[8]; uint64_t value = counter;
        for (int i=7; i>=0; --i) { msg[i] = uint8_t(value); value >>= 8; }
        std::vector<uint8_t> mac;
        if (!hmacDigest(key, msg, sizeof(msg), algorithm, mac) || mac.size() < 20) continue;
        const size_t offset = mac.back() & 0x0f;
        if (offset + 4 > mac.size()) continue;
        uint32_t binary = ((uint32_t(mac[offset]) & 0x7f) << 24) |
            (uint32_t(mac[offset+1]) << 16) | (uint32_t(mac[offset+2]) << 8) | mac[offset+3];
        unsigned digits = static_cast<unsigned>(std::strlen(otp));
        uint32_t mod = 1; for (unsigned i=0; i<digits; ++i) mod *= 10;
        char expected[9] = {};
        uint32_t code = binary % mod;
        for (int i=int(digits)-1; i>=0; --i) { expected[i] = char('0' + code % 10); code /= 10; }
        unsigned diff = 0;
        for (unsigned i=0; i<digits; ++i) diff |= unsigned(expected[i] ^ otp[i]);
        std::fill(mac.begin(), mac.end(), 0);
        if (diff == 0) {
            if (matchedCounter) *matchedCounter = counter;
            if (windowPosition) *windowPosition = static_cast<int>(delta);
            std::fill(key.begin(), key.end(), 0);
            return T2F_OK;
        }
    }
    std::fill(key.begin(), key.end(), 0);
    return T2F_INVALID_OTP;
#else
    if (!initOath()) return T2F_CRYPTO_ERROR;
    const int flags = oathFlag(algorithm);
    if (flags < 0) return T2F_INVALID_ARGUMENT;
    char* secret = nullptr; size_t length = 0;
    if (!decodeOath(encoded, &secret, &length)) { std::free(secret); return T2F_INVALID_SECRET; }
    int position = -1; uint64_t counter = 0;
    const int rc = oath_totp_validate4(secret, length, static_cast<time_t>(unixTime),
        period, 0, window, &position, &counter, flags, otp);
    std::memset(secret, 0, length); std::free(secret);
    if (rc < 0) return rc == OATH_INVALID_OTP ? T2F_INVALID_OTP : T2F_CRYPTO_ERROR;
    if (matchedCounter) *matchedCounter = counter;
    if (windowPosition) *windowPosition = position;
    return T2F_OK;
#endif
}
extern "C" T2F_API int t2f_random_bytes(uint8_t* output, size_t length) {
    if (!output && length) return T2F_INVALID_ARGUMENT;
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, output, static_cast<ULONG>(length),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 ? T2F_OK : T2F_CRYPTO_ERROR;
#elif defined(__linux__)
    size_t done=0; while(done<length){ssize_t n=getrandom(output+done,length-done,0);if(n<=0)return T2F_CRYPTO_ERROR;done+=size_t(n);}return T2F_OK;
#else
    int fd=open("/dev/urandom",O_RDONLY);if(fd<0)return T2F_CRYPTO_ERROR;size_t done=0;while(done<length){ssize_t n=read(fd,output+done,length-done);if(n<=0){close(fd);return T2F_CRYPTO_ERROR;}done+=size_t(n);}close(fd);return T2F_OK;
#endif
}
extern "C" T2F_API size_t t2f_base32_encode(const uint8_t* input,size_t length,char* output,size_t outputSize) {
    if ((!input && length) || !output) return 0;
#if !defined(_WIN32)
    if (!initOath()) return 0;
    char* encoded=nullptr; size_t encodedLength=0;
    if (oath_base32_encode(reinterpret_cast<const char*>(input),length,&encoded,&encodedLength)!=OATH_OK)return 0;
    size_t required=encodedLength+1;
    if(outputSize<required){std::free(encoded);return required;}
    std::memcpy(output,encoded,required);std::free(encoded);return encodedLength;
#else
    size_t required=(length*8+4)/5;
    if(outputSize<required+1)return required+1;
    uint32_t buffer=0;unsigned bits=0;size_t j=0;
    for(size_t i=0;i<length;++i){buffer=(buffer<<8)|input[i];bits+=8;while(bits>=5){bits-=5;output[j++]=alphabet[(buffer>>bits)&31];}}
    if(bits)output[j++]=alphabet[(buffer<<(5-bits))&31];
    output[j]='\0';return j;
#endif
}
