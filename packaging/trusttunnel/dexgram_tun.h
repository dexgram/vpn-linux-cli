// DexGram extension for TrustTunnelClient 1.3.0. SPDX-License-Identifier: Apache-2.0
#pragma once

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <filesystem>
#elif defined(__APPLE__)
#include <cstdlib>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace dexgram {

// Hold the machine-wide lock until TrustTunnel has released its interface.
// Read no credentials and change no routes during this preflight.
class TunGuard {
public:
    TunGuard() = default;
    TunGuard(const TunGuard &) = delete;
    TunGuard &operator=(const TunGuard &) = delete;

    const char *prepare() {
#ifdef _WIN32
        alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
        DWORD size = sizeof(sid);
        BOOL admin = FALSE;
        if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size)
                || !CheckTokenMembership(nullptr, sid, &admin) || !admin) {
            return "ADMIN";
        }
        m_lock = CreateMutexW(nullptr, FALSE, L"Global\\DexGramVPN.Tunnel");
        if (!m_lock || GetLastError() == ERROR_ALREADY_EXISTS) {
            return "BUSY";
        }
        // TrustTunnel can open an existing adapter by name. Do not adopt one
        // whose routes, address and DNS settings belong to another session.
        NET_LUID luid{};
        if (ConvertInterfaceAliasToLuid(L"DexGram VPN", &luid) == NO_ERROR) {
            return "BUSY";
        }
        // The supervisor verified the adjacent file and holds it open.
        // Pin that same module for TrustTunnel's subsequent LoadLibrary call.
        std::wstring path(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!length || length >= path.size()) {
            return "DRIVER";
        }
        path.resize(length);
        const auto dll = std::filesystem::path(path).replace_filename(L"wintun.dll");
        m_driver = LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m_driver) {
            return "DRIVER";
        }
#elif defined(__APPLE__)
        // TrustTunnel invokes route by name. Only use system executables.
        if (geteuid() != 0 || setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1) != 0) {
            return "ADMIN";
        }
        m_lock = open(LOCK_PATH, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        struct stat info{};
        if (m_lock == -1 || fstat(m_lock, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0
                || info.st_nlink != 1 || info.st_size != 0 || (info.st_mode & 077) != 0
                || flock(m_lock, LOCK_EX | LOCK_NB) != 0 || !same_lock()) {
            return "BUSY";
        }
        m_owned = true;
#else
        return "UNSUPPORTED";
#endif
        return nullptr;
    }

    ~TunGuard() {
#ifdef _WIN32
        if (m_driver) {
            FreeLibrary(m_driver);
        }
        if (m_lock) {
            CloseHandle(m_lock);
        }
#elif defined(__APPLE__)
        if (m_lock != -1) {
            if (m_owned && same_lock()) {
                unlink(LOCK_PATH);
            }
            close(m_lock);
        }
#endif
    }

private:
#ifdef _WIN32
    HANDLE m_lock = nullptr;
    HMODULE m_driver = nullptr;
#elif defined(__APPLE__)
    static constexpr const char *LOCK_PATH = "/var/run/dexgram-vpn-utun.lock";
    int m_lock = -1;
    bool m_owned = false;

    // A previous owner may unlink the file between open and flock. Never
    // start a tunnel on an unlinked inode or remove another owner's lock.
    bool same_lock() const {
        struct stat held{}, current{};
        return fstat(m_lock, &held) == 0 && lstat(LOCK_PATH, &current) == 0
                && held.st_dev == current.st_dev && held.st_ino == current.st_ino;
    }
#endif
};

} // namespace dexgram
