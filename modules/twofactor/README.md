# T2F native TOTP engine

## Platform backends
- Windows x64: Microsoft Visual C++ (MSVC) and Windows CNG/BCrypt. No MSYS2, pacman, vcpkg or third-party package installation is needed for the Windows DLL.
- Linux x64: OATH Toolkit liboath >= 2.6.15, installed from the Ubuntu package repository.

The API supports RFC 6238 TOTP with SHA-1, SHA-256 and SHA-512, configurable time period, 6–8 digits and a validation window. Linux delegates OTP primitives to liboath. Windows uses the Microsoft CNG cryptographic provider.

## Replay protection
TOTP alone does not stop reuse of a valid code. Persist the returned matched counter per account and reject any counter less than or equal to the last accepted counter. Keep the validation window narrow and rate-limit failures.

## Build
Windows is built by the Visual Studio generator using the compiler preinstalled on GitHub's windows-latest runner:
```powershell
cmake -S modules/twofactor/native -B build -A x64 -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```
Linux requires liboath-dev:
```bash
sudo apt-get install -y cmake g++ pkg-config liboath-dev
cmake -S modules/twofactor/native -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

This DLL/SO is a native cryptographic helper, not yet an MTA server-module ABI plugin. MTA's official native module interface must still be implemented to expose these calls directly to Lua.
