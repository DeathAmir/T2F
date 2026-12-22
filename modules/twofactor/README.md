# T2F TwoFactor module

## Build matrix
- Windows x64: Microsoft Visual C++ (MSVC) and Windows CNG/BCrypt. No MSYS2 or third-party OATH package is required.
- Linux x64: OATH Toolkit liboath >= 2.6.11 from Ubuntu 24.04 packages. Ubuntu 24.04 currently supplies 2.6.11; the previous >=2.6.15 constraint caused CMake configuration to fail before compilation.

## TOTP
RFC 6238 with SHA-1, SHA-256 and SHA-512, configurable period, 6–8 digits and validation window. Linux uses liboath; Windows uses the Microsoft CNG provider. The CTest smoke test checks the RFC 6238 SHA-1 vector and exercises SHA-256/SHA-512 generation and validation.

## Replay protection
TOTP codes are valid for a time step and can be replayed during that step unless the application prevents it. Persist the returned matched counter per account and reject any counter less than or equal to the last accepted counter. Keep the validation window narrow and rate-limit failures.

## Lua example
See examples/mtasa. The example shows the server-side integration contract: verify the primary password first, require TOTP second, and only then set logged-in state. The client sends only the code; it never chooses an account/player identity.

**Important integration status:** this repository currently builds a cryptographic DLL/SO helper, not a finished MTA server-module ABI plugin. MTA Lua cannot automatically load an arbitrary shared library. The example assumes an MTA resource named `t2f` already exposes the documented functions. The actual MTA SDK binding and enrollment/verification resource implementation still need to be completed before the example can run unchanged on a live server. Do not treat the sample as a working end-to-end authentication system yet.
