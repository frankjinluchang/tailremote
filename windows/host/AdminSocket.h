#pragma once
#include <winsock2.h>
#include <windows.h>
#include <string>
#include <vector>

namespace tv::admin_socket {

// Owns the AF_UNIX admin listener path, its startup lock, and the identity of
// the socket file this process created. The HTTP server may adopt `socket`
// after create(); destroy() only unlinks the path while its file identity still
// matches.
struct Listener {
    SOCKET socket = INVALID_SOCKET;
    HANDLE lock = INVALID_HANDLE_VALUE;
    std::wstring path;
    DWORD volumeSerial = 0;
    DWORD fileIndexHigh = 0;
    DWORD fileIndexLow = 0;
    bool haveIdentity = false;
};

std::wstring defaultPath(int port);

// Creates the private directory and an AF_UNIX listener at `path` for the
// authorized user's SID. Refuses live sockets, non-socket paths, reparse
// ancestors, and unverifiable ACLs. On failure no socket is left behind.
bool create(const std::wstring& path, const std::vector<unsigned char>& authorizedUserSid,
            Listener* out, std::string* err = nullptr);

// Closes any socket still owned by the listener, removes the socket path only
// when it still names the socket created by create(), then releases the lock.
void destroy(Listener& listener);

// True only for an NTFS reparse point with tag IO_REPARSE_TAG_AF_UNIX.
bool isAfunixSocketPath(const std::wstring& path, std::string* why = nullptr);

// Connects to the socket with a bounded timeout. Returns true when a live
// listener accepted the connection. On failure `wsaError` is the Winsock code
// (WSAECONNREFUSED for a stale socket, WSAETIMEDOUT for a hung listener).
bool probeLive(const std::wstring& path, int timeoutMs, int* wsaError = nullptr);

} // namespace tv::admin_socket
