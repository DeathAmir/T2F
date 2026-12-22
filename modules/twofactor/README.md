# T2F TwoFactor native cryptography

The native helper now uses **OATH Toolkit liboath** for the OTP algorithms and Base32 handling. It does not contain a home-grown SHA-1, HMAC, HOTP or TOTP implementation.

## Dependency
- liboath 2.6.15 or newer (OATH Toolkit).
- C++17 compiler, CMake 3.20+, pkg-config.
- Windows build uses MSYS2 MinGW64 packages; Linux uses the distribution liboath development package.

The OATH Toolkit implements RFC 4226 HOTP and RFC 6238 TOTP. This module exposes SHA-1, SHA-256 and SHA-512 TOTP through liboath's advanced generate2/validate4 APIs, configurable period, 6-8 digits and validation window. Current dependency floor is 2.6.15 to avoid known affected older releases.

## C ABI
```cpp
char code[9];
t2f_totp_generate(base32Secret, unixTime, 30, 6, T2F_SHA256, code, sizeof(code));
uint64_t matchedCounter = 0;
int offset = 0;
int result = t2f_totp_validate(base32Secret, unixTime, 30, 1,
    T2F_SHA256, submittedCode, &matchedCounter, &offset);
```

Persist the last accepted counter for each account and reject any matched counter less than or equal to it. This is the application-level replay defense; TOTP itself is time-based and does not inherently prevent a code from being submitted more than once. Keep the validation window narrow (normally 1 step in each direction) and rate-limit failures.

The library provides Base32 encode/decode and RFC TOTP generation/validation. Random secret generation uses the operating system CSPRNG (BCryptGenRandom on Windows, getrandom on Linux, /dev/urandom fallback).

## Build
```sh
cmake -S modules/twofactor/native -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

GitHub Actions builds Windows DLL and Linux SO artifacts. The runtime must also be able to locate the liboath shared library. Package or bundle the correct liboath runtime with the deployment; do not assume the T2F DLL/SO is self-contained.

## MTA integration
This is a native cryptographic helper with a stable C ABI. It is not, by itself, an MTA server-module plugin, and MTA Lua cannot automatically load arbitrary DLL/SO files. The official MTA module binding layer is still required before Lua exports can call these functions directly.
