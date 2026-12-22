# T2F TwoFactor

C++17 cryptographic helper exports RFC 6238 TOTP (SHA-1), OS CSPRNG and Base32 functions. CMake builds DLL on Windows and SO on Linux. GitHub Actions publishes both build artifacts.

Important: this is a native helper library, not yet an MTA server-module ABI plugin. MTA does not expose a generic Lua FFI loader. The Lua resource and native helper therefore need an explicit official MTA SDK binding before the Lua exports can call native code. Do not copy this DLL/SO into the MTA modules directory and assume it will load.

Lua resource API is documented in resource/meta.xml. Call verify only after password authentication and before granting logged-in state. Treat secrets as server-only data.
