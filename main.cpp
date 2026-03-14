// securecomm_platform_single.cpp
// Windows-only single-file authority relay, embedded website, chat/file transfer, edge control, and home-node relay foundation.
//
// Added in this version:
//   - Persistent server identity key with pinned SHA-256 public-key fingerprint
//   - Server-authenticated ECDH handshake using ECDSA-P256 signature
//   - TOFU pin store for easy first run, plus optional explicit --pin enforcement
//   - Simple room-id + password authentication flow
//   - Optional auto-generated client name when omitted
//   - Node relay mode for home servers using raw IPs or domains
//   - Per-client reverse-proxy forwarding from node -> authority so peers never learn each other's IPs
//
// Security note:
//   - This implements server public-key pinning for the custom protocol rather than TLS/X.509.
//   - First connection uses trust-on-first-use unless the client is started with --pin <hex>.
//
// Build (Visual Studio Developer Command Prompt):
//   cl /EHsc /std:c++17 securecomm_platform_single.cpp ws2_32.lib bcrypt.lib
//
// Authority:
//   securecomm_platform_single.exe authority 9000 8080
//
// Client:
//   securecomm_platform_single.exe client 127.0.0.1 9000 main mypassword Ben
//   securecomm_platform_single.exe client 127.0.0.1 9000 main mypassword Ben --pin <64-hex-pin>
//
// Edge node:
//   securecomm_platform_single.exe edge 127.0.0.1 9000 edge-sydney-01 node-secret Sydney-Edge --pin <64-hex-pin>
//
// Commands from client stdin:
//   hello everyone
//   /join otherroom otherpassword
//   /sendfile C:\path\to\file.bin
//   /pin
//   /quit

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mstcpip.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace cfg {
    constexpr uint32_t kMagic = 0x53434F4D; // SCOM
    constexpr uint32_t kVersion = 7;
    constexpr uint32_t kAesKeyBytes = 32;
    constexpr uint32_t kNonceBytes = 12;
    constexpr uint32_t kTagBytes = 16;
    constexpr uint32_t kMaxPlainPayload = 8 * 1024 * 1024;
    constexpr uint32_t kMaxCipherPayload = kMaxPlainPayload + 1024;
    constexpr uint32_t kDefaultHubPort = 9000;
    constexpr uint32_t kDefaultHttpPort = 8080;
    constexpr uint32_t kChunkSize = 64 * 1024;
    constexpr uint32_t kHeartbeatMs = 5000;
    constexpr size_t   kMaxNameLen = 64;
    constexpr size_t   kMaxRoomLen = 64;
    constexpr size_t   kMaxPasswordLen = 96;
    constexpr size_t   kMaxTextLen = 256 * 1024;
    constexpr size_t   kPinHexLen = 64;
    constexpr size_t   kMaxNodeIdLen = 64;
    constexpr size_t   kMaxNodeTokenLen = 96;
    constexpr uint32_t kSocketRecvTimeoutMs = 30000;
    constexpr uint32_t kSocketSendTimeoutMs = 30000;
    constexpr uint32_t kKeepAliveIdleMs = 15000;
    constexpr uint32_t kKeepAliveIntervalMs = 5000;
    constexpr uint32_t kConnectTimeoutMs = 10000;
    constexpr uint64_t kMsgRatePerSec = 20;
    constexpr uint64_t kMsgBurst = 40;
    constexpr uint64_t kClientFileBytesPerSec = 2ull * 1024ull * 1024ull;
    constexpr uint64_t kClientFileBurstBytes = 4ull * 1024ull * 1024ull;
    constexpr uint64_t kRoomFileBytesPerSec = 8ull * 1024ull * 1024ull;
    constexpr uint64_t kRoomFileBurstBytes = 16ull * 1024ull * 1024ull;
    constexpr uint64_t kLogRotateBytes = 1024ull * 1024ull;
    constexpr uint32_t kLogRotateCount = 3;
    constexpr uint64_t kRoomPbkdf2Iterations = 150000;
    constexpr uint32_t kReconnectInitialBackoffMs = 1000;
    constexpr uint32_t kReconnectMaxBackoffMs = 30000;
    constexpr uint64_t kPeerSendQueueHighWaterBytes = 8ull * 1024ull * 1024ull;
    constexpr uint64_t kReplayWindowSize = 64;
}


enum PacketType : uint32_t {
    PKT_REGISTER = 1,
    PKT_JOIN = 2,
    PKT_MESSAGE = 3,
    PKT_PING = 4,
    PKT_PONG = 5,
    PKT_FILE_BEGIN = 6,
    PKT_FILE_CHUNK = 7,
    PKT_FILE_END = 8,
    PKT_FILE_RESUME = 9,
    PKT_PEER_LIST = 10,
    PKT_SYSTEM_NOTICE = 11,
    PKT_AUTH = 12,
    PKT_NODE_AUTH = 13,
    PKT_PROXY_AUTH = 14,
    PKT_ROOM_E2EE = 15,

    // Present in this single file as scaffolds / placeholders for later work.
    PKT_UDP_INFO = 100,
    PKT_UDP_PUNCH = 101,
    PKT_UDP_DATA = 102,
    PKT_VOICE_FRAME = 103,
    PKT_VIDEO_FRAME = 104,
    PKT_WEB_SIGNAL = 105,
};

#pragma pack(push, 1)
struct PacketHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t type;
    uint64_t sequence;
    uint32_t payloadSize;
};

struct RecordHeader {
    uint64_t sequence;
    uint32_t cipherSize;
};

struct FileBegin {
    uint64_t transferId;
    uint64_t fileSize;
    char filename[260];
};

struct FileChunk {
    uint64_t transferId;
    uint64_t offset;
    uint32_t size;
    // followed by size bytes
};

struct FileEnd {
    uint64_t transferId;
    uint64_t fileSize;
    uint8_t mac[32];
};

struct FileResume {
    uint64_t transferId;
    uint64_t offset;
};

struct RoomAuth {
    char room[cfg::kMaxRoomLen + 1];
    uint8_t verifier[32];
    char name[cfg::kMaxNameLen + 1];
};

enum RoomSealedKind : uint32_t {
    ROOMMSG_TEXT = 1,
    ROOMMSG_FILE_BEGIN = 2,
    ROOMMSG_FILE_CHUNK = 3,
    ROOMMSG_FILE_END = 4,
};

struct RoomSealedHeader {
    uint32_t kind;
    uint32_t flags;
    uint32_t cipherSize;
    uint32_t plainSize;
    uint8_t nonce[cfg::kNonceBytes];
    uint8_t tag[cfg::kTagBytes];
};

struct NodeAuth {
    char nodeId[cfg::kMaxNodeIdLen + 1];
    char token[cfg::kMaxNodeTokenLen + 1];
    char displayName[cfg::kMaxNameLen + 1];
};

struct ProxyAuth {
    char nodeId[cfg::kMaxNodeIdLen + 1];
    char token[cfg::kMaxNodeTokenLen + 1];
    char displayName[cfg::kMaxNameLen + 1];
};
#pragma pack(pop)

enum ConnectionRole : uint32_t {
    ROLE_UNKNOWN = 0,
    ROLE_CLIENT = 1,
    ROLE_EDGE = 2,
};

static std::atomic<bool> gShutdownRequested{ false };

static std::string appdata_base_dir();
static void ensure_directory_chain(const std::string& dir);

enum class LogSeverity { Debug, Info, Warn, Error };

static std::string now_string() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::ostringstream oss;
    oss << std::setfill('0')
        << std::setw(4) << st.wYear << "-"
        << std::setw(2) << st.wMonth << "-"
        << std::setw(2) << st.wDay << " "
        << std::setw(2) << st.wHour << ":"
        << std::setw(2) << st.wMinute << ":"
        << std::setw(2) << st.wSecond;
    return oss.str();
}

static const char* log_severity_name(LogSeverity sev) {
    switch (sev) {
    case LogSeverity::Debug: return "DEBUG";
    case LogSeverity::Info:  return "INFO";
    case LogSeverity::Warn:  return "WARN";
    case LogSeverity::Error: return "ERROR";
    default: return "INFO";
    }
}

class Logger {
public:
    void init(const std::string& baseDir) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (initialized_) return;
        ensure_directory_chain(baseDir);
        path_ = baseDir + "\\securecomm.log";
        initialized_ = true;
    }

    void write(LogSeverity sev, const std::string& msg) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!initialized_) {
            const std::string dir = appdata_base_dir();
            ensure_directory_chain(dir);
            path_ = dir + "\\securecomm.log";
            initialized_ = true;
        }
        rotate_if_needed();
        const std::string line = "[" + now_string() + "] [" + log_severity_name(sev) + "] " + msg + "\n";
        std::cout << line;
        std::ofstream ofs(path_, std::ios::binary | std::ios::app);
        if (ofs) ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
    }

private:
    void rotate_if_needed() {
        if (path_.empty()) return;
        std::ifstream ifs(path_, std::ios::binary | std::ios::ate);
        if (!ifs) return;
        const auto size = static_cast<uint64_t>(ifs.tellg());
        if (size < cfg::kLogRotateBytes) return;
        ifs.close();

        for (int i = static_cast<int>(cfg::kLogRotateCount); i >= 1; --i) {
            const std::string src = (i == 1) ? path_ : (path_ + "." + std::to_string(i - 1));
            const std::string dst = path_ + "." + std::to_string(i);
            DeleteFileA(dst.c_str());
            MoveFileExA(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
        }
    }

    std::mutex mtx_;
    std::string path_;
    bool initialized_ = false;
};

static Logger gLogger;

static void log_line(const std::string& s) { gLogger.write(LogSeverity::Info, s); }
static void log_warn(const std::string& s) { gLogger.write(LogSeverity::Warn, s); }
static void log_error(const std::string& s) { gLogger.write(LogSeverity::Error, s); }

static std::string file_name_only(const std::string& path) {
    const char* p = strrchr(path.c_str(), '\\');
    if (!p) p = strrchr(path.c_str(), '/');
    return p ? std::string(p + 1) : path;
}

template <size_t N>
static void copy_trunc_cstr(char(&dst)[N], const std::string& src) {
    static_assert(N > 0, "destination must have space for a terminator");
    const size_t n = std::min(src.size(), N - 1);
    if (n) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
    if (n + 1 < N) std::memset(dst + n + 1, 0, N - (n + 1));
}

static std::string sanitize_filename(const std::string& in) {
    std::string s = file_name_only(in);
    for (char& c : s) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (c == '<' || c == '>' || c == ':' || c == '"' || c == '/' || c == '\\' ||
            c == '|' || c == '?' || c == '*' || uc < 32) {
            c = '_';
        }
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '.')) s.pop_back();
    if (s.empty()) s = "file.bin";
    return s;
}

static bool file_exists(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    return !!ifs;
}

static std::string make_unique_recv_name(const std::string& baseName) {
    const std::string safe = sanitize_filename(baseName);
    std::string candidate = "recv_" + safe;
    if (!file_exists(candidate)) return candidate;

    const size_t dot = safe.find_last_of('.');
    const std::string stem = (dot == std::string::npos) ? safe : safe.substr(0, dot);
    const std::string ext = (dot == std::string::npos) ? std::string() : safe.substr(dot);

    for (int i = 1; i < 1000000; ++i) {
        candidate = "recv_" + stem + "_" + std::to_string(i) + ext;
        if (!file_exists(candidate)) return candidate;
    }
    return "recv_" + safe + "_fallback";
}

static bool send_all(SOCKET s, const void* data, size_t len) {
    const char* p = static_cast<const char*>(data);
    while (len > 0) {
        const int n = send(s, p, static_cast<int>(std::min<size_t>(len, 1 << 20)), 0);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

static bool recv_all(SOCKET s, void* data, size_t len) {
    char* p = static_cast<char*>(data);
    while (len > 0) {
        const int n = recv(s, p, static_cast<int>(std::min<size_t>(len, 1 << 20)), 0);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

static bool random_bytes(uint8_t* out, size_t len) {
    return NT_SUCCESS(BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

static void close_socket_quiet(SOCKET& s) {
    if (s == INVALID_SOCKET) return;

    shutdown(s, SD_SEND);

    char drainBuf[512];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;

        const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        timeval tv{};
        tv.tv_sec = static_cast<long>(remain.count() / 1000);
        tv.tv_usec = static_cast<long>((remain.count() % 1000) * 1000);

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        const int sel = select(0, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) break;
        const int n = recv(s, drainBuf, static_cast<int>(sizeof(drainBuf)), 0);
        if (n <= 0) break;
    }

    shutdown(s, SD_BOTH);
    closesocket(s);
    s = INVALID_SOCKET;
}

static void apply_socket_options(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    const DWORD recvMs = cfg::kSocketRecvTimeoutMs;
    const DWORD sendMs = cfg::kSocketSendTimeoutMs;
    const BOOL keepAlive = TRUE;
    const BOOL noDelay = TRUE;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&recvMs), sizeof(recvMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendMs), sizeof(sendMs));
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepAlive), sizeof(keepAlive));
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));

    tcp_keepalive ka{};
    ka.onoff = 1;
    ka.keepalivetime = cfg::kKeepAliveIdleMs;
    ka.keepaliveinterval = cfg::kKeepAliveIntervalMs;
    DWORD bytes = 0;
    WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &bytes, nullptr, nullptr);
}

static std::string trim_copy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

static bool parse_port(const char* s, uint16_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const unsigned long v = std::strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > 65535UL) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

static SOCKET connect_to_host(const std::string& host, uint16_t port, std::string* outResolved = nullptr) {
    if (host.empty() || port == 0) return INVALID_SOCKET;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* result = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &result) != 0 || !result) {
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* ai = result; ai; ai = ai->ai_next) {
        SOCKET cand = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (cand == INVALID_SOCKET) continue;

        u_long nb = 1;
        ioctlsocket(cand, FIONBIO, &nb);
        const int rc = connect(cand, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        if (rc == 0 || WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS || WSAGetLastError() == WSAEINVAL) {
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(cand, &wfds);
            FD_SET(cand, &efds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(cfg::kConnectTimeoutMs / 1000);
            tv.tv_usec = static_cast<long>((cfg::kConnectTimeoutMs % 1000) * 1000);
            const int sel = select(0, nullptr, &wfds, &efds, &tv);
            if (sel > 0 && FD_ISSET(cand, &wfds)) {
                int soErr = 0;
                int soLen = sizeof(soErr);
                if (getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0) {
                    nb = 0;
                    ioctlsocket(cand, FIONBIO, &nb);
                    apply_socket_options(cand);
                    s = cand;
                    if (outResolved) {
                        char hostBuf[NI_MAXHOST]{};
                        if (getnameinfo(ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen),
                            hostBuf, static_cast<DWORD>(sizeof(hostBuf)),
                            nullptr, 0, NI_NUMERICHOST) == 0) {
                            *outResolved = hostBuf;
                        }
                        else {
                            *outResolved = host;
                        }
                    }
                    break;
                }
            }
        }

        closesocket(cand);
    }

    freeaddrinfo(result);
    return s;
}


static bool sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    PUCHAR hashObject = nullptr;
    ULONG cbHashObject = 0, cbData = 0, cbHash = 0;
    bool ok = false;

    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(st)) goto cleanup;

    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&cbHashObject), sizeof(cbHashObject), &cbData, 0);
    if (!NT_SUCCESS(st) || cbHashObject == 0) goto cleanup;

    st = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&cbHash), sizeof(cbHash), &cbData, 0);
    if (!NT_SUCCESS(st) || cbHash != 32) goto cleanup;

    hashObject = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, cbHashObject));
    if (!hashObject) goto cleanup;

    st = BCryptCreateHash(alg, &hash, hashObject, cbHashObject, nullptr, 0, 0);
    if (!NT_SUCCESS(st)) goto cleanup;

    st = BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
    if (!NT_SUCCESS(st)) goto cleanup;

    st = BCryptFinishHash(hash, out, 32, 0);
    if (!NT_SUCCESS(st)) goto cleanup;

    ok = true;

cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (hashObject) HeapFree(GetProcessHeap(), 0, hashObject);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool hmac_sha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    PUCHAR hashObject = nullptr;
    ULONG cbHashObject = 0, cbData = 0, cbHash = 0;
    bool ok = false;

    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!NT_SUCCESS(st)) goto cleanup;
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&cbHashObject), sizeof(cbHashObject), &cbData, 0);
    if (!NT_SUCCESS(st) || cbHashObject == 0) goto cleanup;
    st = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&cbHash), sizeof(cbHash), &cbData, 0);
    if (!NT_SUCCESS(st) || cbHash != 32) goto cleanup;
    hashObject = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, cbHashObject));
    if (!hashObject) goto cleanup;
    st = BCryptCreateHash(alg, &hash, hashObject, cbHashObject, const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0);
    if (!NT_SUCCESS(st)) goto cleanup;
    if (len) {
        st = BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
        if (!NT_SUCCESS(st)) goto cleanup;
    }
    st = BCryptFinishHash(hash, out, 32, 0);
    if (!NT_SUCCESS(st)) goto cleanup;
    ok = true;
cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (hashObject) {
        SecureZeroMemory(hashObject, cbHashObject);
        HeapFree(GetProcessHeap(), 0, hashObject);
    }
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

class HmacSha256State {
public:
    HmacSha256State() = default;
    ~HmacSha256State() { reset(); }
    HmacSha256State(const HmacSha256State&) = delete;
    HmacSha256State& operator=(const HmacSha256State&) = delete;

    bool init(const uint8_t* key, size_t keyLen) {
        reset();
        NTSTATUS st = BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (!NT_SUCCESS(st)) return false;
        ULONG cbData = 0, cbHash = 0;
        st = BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&cbHashObject_), sizeof(cbHashObject_), &cbData, 0);
        if (!NT_SUCCESS(st) || cbHashObject_ == 0) return false;
        st = BCryptGetProperty(alg_, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&cbHash), sizeof(cbHash), &cbData, 0);
        if (!NT_SUCCESS(st) || cbHash != 32) return false;
        hashObject_ = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, cbHashObject_));
        if (!hashObject_) return false;
        st = BCryptCreateHash(alg_, &hash_, hashObject_, cbHashObject_, const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0);
        return NT_SUCCESS(st);
    }

    bool update(const void* data, size_t len) {
        if (!hash_) return false;
        if (!len) return true;
        return NT_SUCCESS(BCryptHashData(hash_, const_cast<PUCHAR>(static_cast<const uint8_t*>(data)), static_cast<ULONG>(len), 0));
    }

    bool finish(uint8_t out[32]) {
        if (!hash_) return false;
        const NTSTATUS st = BCryptFinishHash(hash_, out, 32, 0);
        reset();
        return NT_SUCCESS(st);
    }

private:
    void reset() {
        if (hash_) { BCryptDestroyHash(hash_); hash_ = nullptr; }
        if (hashObject_) {
            SecureZeroMemory(hashObject_, cbHashObject_);
            HeapFree(GetProcessHeap(), 0, hashObject_);
            hashObject_ = nullptr;
        }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
        cbHashObject_ = 0;
    }

    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    PUCHAR hashObject_ = nullptr;
    ULONG cbHashObject_ = 0;
};

static bool hkdf_extract_sha256(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen, uint8_t prk[32]) {
    static const uint8_t zeroSalt[32]{};
    if (!salt || saltLen == 0) {
        salt = zeroSalt;
        saltLen = sizeof(zeroSalt);
    }
    return hmac_sha256(salt, saltLen, ikm, ikmLen, prk);
}

static bool hkdf_expand_sha256(const uint8_t prk[32], const uint8_t* info, size_t infoLen, uint8_t* out, size_t outLen) {
    uint8_t t[32]{};
    size_t pos = 0;
    uint8_t counter = 1;
    size_t tLen = 0;
    while (pos < outLen && counter != 0) {
        std::vector<uint8_t> buf;
        buf.reserve(tLen + infoLen + 1);
        if (tLen) buf.insert(buf.end(), t, t + tLen);
        if (infoLen) buf.insert(buf.end(), info, info + infoLen);
        buf.push_back(counter);
        if (!hmac_sha256(prk, 32, buf.data(), buf.size(), t)) {
            SecureZeroMemory(t, sizeof(t));
            return false;
        }
        tLen = 32;
        const size_t take = std::min<size_t>(32, outLen - pos);
        std::memcpy(out + pos, t, take);
        pos += take;
        ++counter;
    }
    SecureZeroMemory(t, sizeof(t));
    return pos == outLen;
}

static bool hkdf_expand_label(const uint8_t prk[32], const char* label, uint8_t* out, size_t outLen) {
    return hkdf_expand_sha256(prk, reinterpret_cast<const uint8_t*>(label), std::strlen(label), out, outLen);
}

static bool secure_equal_bytes(const uint8_t* a, const uint8_t* b, size_t n) noexcept {
    if (n == 0) return true;

    uint64_t acc = 0;
    const size_t words = n / 8;
    const size_t tail = n % 8;

    for (size_t i = 0; i < words; ++i) {
        uint64_t va = 0;
        uint64_t vb = 0;
        std::memcpy(&va, a + i * 8, 8);
        std::memcpy(&vb, b + i * 8, 8);
        acc |= (va ^ vb);
    }

    uint8_t tailDiff = 0;
    for (size_t i = 0; i < tail; ++i) {
        tailDiff |= static_cast<uint8_t>(a[words * 8 + i] ^ b[words * 8 + i]);
    }
    acc |= static_cast<uint64_t>(tailDiff);

    return ((((acc - 1ULL) >> 63) & 1ULL) != 0);
}

static std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2 + 0] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool hex_decode_exact(const std::string& s, uint8_t* out, size_t outLen) {
    if (s.size() != outLen * 2) return false;
    for (size_t i = 0; i < outLen; ++i) {
        const int hi = hex_nibble(s[i * 2 + 0]);
        const int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

static std::string appdata_base_dir() {
    char buf[MAX_PATH * 4]{};
    const DWORD n = GetEnvironmentVariableA("APPDATA", buf, static_cast<DWORD>(sizeof(buf)));
    if (n > 0 && n < sizeof(buf)) return std::string(buf) + "\\SecureComm";
    return ".\\SecureComm";
}

static void ensure_directory_chain(const std::string& dir) {
    if (dir.empty()) return;
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        const char c = dir[i];
        if (c == '\\' || c == '/') {
            if (!cur.empty() && cur.back() != ':' && cur != "\\") CreateDirectoryA(cur.c_str(), nullptr);
        }
    }
    CreateDirectoryA(dir.c_str(), nullptr);
}

static std::string known_pins_path() {
    const std::string dir = appdata_base_dir();
    ensure_directory_chain(dir);
    return dir + "\\known_server_pins.txt";
}

static std::string server_identity_path() {
    const std::string dir = appdata_base_dir();
    ensure_directory_chain(dir);
    return dir + "\\server_identity_p256.key";
}

static std::string approved_nodes_path() {
    const std::string dir = appdata_base_dir();
    ensure_directory_chain(dir);
    return dir + "\\approved_nodes.txt";
}

static std::string admin_token_path() {
    const std::string dir = appdata_base_dir();
    ensure_directory_chain(dir);
    return dir + "\\admin_token.txt";
}

static std::string make_pin_key(const std::string& host, uint16_t port) {
    return host + ":" + std::to_string(port);
}

static std::unordered_map<std::string, std::string> load_known_pins() {
    std::unordered_map<std::string, std::string> out;
    std::ifstream ifs(known_pins_path(), std::ios::binary);
    if (!ifs) return out;
    std::string line;
    while (std::getline(ifs, line)) {
        line = trim_copy(line);
        if (line.empty() || line[0] == '#') continue;
        const size_t sp = line.find(' ');
        if (sp == std::string::npos) continue;
        std::string key = trim_copy(line.substr(0, sp));
        std::string pin = trim_copy(line.substr(sp + 1));
        if (!key.empty() && pin.size() == cfg::kPinHexLen) out[key] = pin;
    }
    return out;
}

static bool save_known_pins(const std::unordered_map<std::string, std::string>& pins) {
    const std::string path = known_pins_path();
    const std::string tmp = path + ".tmp";
    std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    for (const auto& kv : pins) ofs << kv.first << ' ' << kv.second << "\n";
    ofs.close();
    if (!ofs) return false;
    DeleteFileA(path.c_str());
    return MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) != 0;
}

static bool update_known_pin(const std::string& host, uint16_t port, const std::string& pinHex) {
    auto pins = load_known_pins();
    pins[make_pin_key(host, port)] = pinHex;
    return save_known_pins(pins);
}

static std::string lookup_known_pin(const std::string& host, uint16_t port) {
    const auto pins = load_known_pins();
    const auto it = pins.find(make_pin_key(host, port));
    return (it == pins.end()) ? std::string() : it->second;
}

static std::string clean_fixed_cstr(const char* buf, size_t cap) {
    size_t n = 0;
    while (n < cap && buf[n] != '\0') ++n;
    return trim_copy(std::string(buf, buf + n));
}

static bool derive_file_mac_key(const uint8_t roomKey[32], uint64_t transferId, uint64_t fileSize, const std::string& filename, uint8_t outKey[32]) {
    HmacSha256State h;
    static const char label[] = "SCOM file mac key v1";
    const uint32_t nameLen = static_cast<uint32_t>(std::min<size_t>(filename.size(), 1024));
    if (!h.init(roomKey, 32)) return false;
    return h.update(label, sizeof(label) - 1)
        && h.update(&transferId, sizeof(transferId))
        && h.update(&fileSize, sizeof(fileSize))
        && h.update(&nameLen, sizeof(nameLen))
        && h.update(filename.data(), nameLen)
        && h.finish(outKey);
}

static bool compute_file_mac_from_path(const std::string& path,
    const uint8_t macKey[32],
    uint64_t transferId,
    uint64_t fileSize,
    const std::string& filename,
    uint8_t outMac[32]) {
    HmacSha256State h;
    static const char label[] = "SCOM file mac data v1";
    const uint32_t nameLen = static_cast<uint32_t>(std::min<size_t>(filename.size(), 1024));
    if (!h.init(macKey, 32)) return false;
    if (!h.update(label, sizeof(label) - 1)) return false;
    if (!h.update(&transferId, sizeof(transferId))) return false;
    if (!h.update(&fileSize, sizeof(fileSize))) return false;
    if (!h.update(&nameLen, sizeof(nameLen))) return false;
    if (!h.update(filename.data(), nameLen)) return false;

    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::vector<char> buf(256 * 1024);
    uint64_t totalRead = 0;
    while (ifs) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = ifs.gcount();
        if (got <= 0) break;
        totalRead += static_cast<uint64_t>(got);
        if (!h.update(buf.data(), static_cast<size_t>(got))) return false;
    }
    if (totalRead != fileSize) return false;
    return h.finish(outMac);
}

static std::string make_guest_name() {
    uint32_t v = 0;
    if (!random_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v))) v = static_cast<uint32_t>(GetTickCount());
    std::ostringstream oss;
    oss << "user-" << std::hex << std::setw(8) << std::setfill('0') << v;
    return oss.str();
}

static bool pbkdf2_sha256(const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    uint64_t iterations,
    uint8_t* out, size_t outLen) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    bool ok = false;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!NT_SUCCESS(st)) goto cleanup;
    st = BCryptDeriveKeyPBKDF2(alg,
        const_cast<PUCHAR>(password), static_cast<ULONG>(passwordLen),
        const_cast<PUCHAR>(salt), static_cast<ULONG>(saltLen),
        static_cast<ULONGLONG>(iterations),
        out, static_cast<ULONG>(outLen), 0);
    ok = NT_SUCCESS(st);
cleanup:
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool derive_room_auth_verifier(const std::string& room, const std::string& password, std::array<uint8_t, 32>& out) {
    const std::string salt = std::string("SCOM room auth v1:") + room;
    return pbkdf2_sha256(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
        reinterpret_cast<const uint8_t*>(salt.data()), salt.size(),
        cfg::kRoomPbkdf2Iterations, out.data(), out.size());
}

static bool derive_room_e2ee_key(const std::string& room, const std::string& password, std::array<uint8_t, 32>& out) {
    const std::string salt = std::string("SCOM room e2ee v1:") + room;
    return pbkdf2_sha256(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
        reinterpret_cast<const uint8_t*>(salt.data()), salt.size(),
        cfg::kRoomPbkdf2Iterations, out.data(), out.size());
}

static void build_handshake_transcript(const std::vector<uint8_t>& clientPub,
    const std::vector<uint8_t>& serverPub,
    std::vector<uint8_t>& out) {
    static const char kLabel[] = "SCOM-HS-V2";
    out.clear();
    const uint32_t csz = static_cast<uint32_t>(clientPub.size());
    const uint32_t ssz = static_cast<uint32_t>(serverPub.size());
    out.insert(out.end(), kLabel, kLabel + sizeof(kLabel) - 1);
    out.insert(out.end(), reinterpret_cast<const uint8_t*>(&csz), reinterpret_cast<const uint8_t*>(&csz) + sizeof(csz));
    out.insert(out.end(), clientPub.begin(), clientPub.end());
    out.insert(out.end(), reinterpret_cast<const uint8_t*>(&ssz), reinterpret_cast<const uint8_t*>(&ssz) + sizeof(ssz));
    out.insert(out.end(), serverPub.begin(), serverPub.end());
}

static void make_nonce_from_sequence(const uint8_t prefix[4], uint64_t seq, uint8_t nonce[cfg::kNonceBytes]) {
    std::memcpy(nonce, prefix, 4);
    nonce[4] = static_cast<uint8_t>((seq >> 56) & 0xFF);
    nonce[5] = static_cast<uint8_t>((seq >> 48) & 0xFF);
    nonce[6] = static_cast<uint8_t>((seq >> 40) & 0xFF);
    nonce[7] = static_cast<uint8_t>((seq >> 32) & 0xFF);
    nonce[8] = static_cast<uint8_t>((seq >> 24) & 0xFF);
    nonce[9] = static_cast<uint8_t>((seq >> 16) & 0xFF);
    nonce[10] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    nonce[11] = static_cast<uint8_t>(seq & 0xFF);
}

static void build_key_confirmation_material(const uint8_t transcriptHash[32], const char* label, std::vector<uint8_t>& out) {
    out.assign(transcriptHash, transcriptHash + 32);
    out.insert(out.end(), label, label + std::strlen(label));
}

static void build_room_sealed_aad(uint32_t kind, uint32_t flags, uint32_t plainSize, std::array<uint8_t, 20>& aad) {
    static const uint32_t kRoomMagic = 0x52454532; // REE2
    std::memcpy(aad.data() + 0, &kRoomMagic, sizeof(kRoomMagic));
    std::memcpy(aad.data() + 4, &kind, sizeof(kind));
    std::memcpy(aad.data() + 8, &flags, sizeof(flags));
    std::memcpy(aad.data() + 12, &plainSize, sizeof(plainSize));
    const uint32_t version = 1;
    std::memcpy(aad.data() + 16, &version, sizeof(version));
}

static std::string json_escape(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
        case '"': oss << "\\\""; break;
        case '\\': oss << "\\\\"; break;
        case '\b': oss << "\\b"; break;
        case '\f': oss << "\\f"; break;
        case '\n': oss << "\\n"; break;
        case '\r': oss << "\\r"; break;
        case '\t': oss << "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)(unsigned char)c << std::dec;
            }
            else {
                oss << c;
            }
        }
    }
    return oss.str();
}

static std::string url_decode(std::string s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out.push_back(' ');
        }
        else if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hex_nibble(s[i + 1]);
            const int lo = hex_nibble(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
            }
            else {
                out.push_back(s[i]);
            }
        }
        else {
            out.push_back(s[i]);
        }
    }
    return out;
}

static std::unordered_map<std::string, std::string> parse_form_urlencoded(const std::string& body) {
    std::unordered_map<std::string, std::string> out;
    size_t pos = 0;
    while (pos <= body.size()) {
        const size_t amp = body.find('&', pos);
        const std::string part = body.substr(pos, amp == std::string::npos ? std::string::npos : (amp - pos));
        const size_t eq = part.find('=');
        const std::string k = url_decode(eq == std::string::npos ? part : part.substr(0, eq));
        const std::string v = url_decode(eq == std::string::npos ? std::string() : part.substr(eq + 1));
        if (!k.empty()) out[k] = v;
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return out;
}

static std::unordered_map<std::string, std::string> parse_query_string(const std::string& query) {
    return parse_form_urlencoded(query);
}

class EcdhP256 {
public:
    EcdhP256() = default;
    ~EcdhP256() { reset(); }

    EcdhP256(const EcdhP256&) = delete;
    EcdhP256& operator=(const EcdhP256&) = delete;

    bool generate() {
        reset();

        NTSTATUS st = BCryptOpenAlgorithmProvider(&alg_, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0);
        if (!NT_SUCCESS(st)) return false;

        st = BCryptGenerateKeyPair(alg_, &key_, 256, 0);
        if (!NT_SUCCESS(st)) return false;

        st = BCryptFinalizeKeyPair(key_, 0);
        if (!NT_SUCCESS(st)) return false;

        ULONG cb = 0;
        st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0);
        if (!NT_SUCCESS(st) || cb == 0) return false;

        pub_.resize(cb);
        st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub_.data(), cb, &cb, 0);
        if (!NT_SUCCESS(st)) return false;

        pub_.resize(cb);
        return true;
    }

    const std::vector<uint8_t>& public_blob() const { return pub_; }

    bool derive_key_from_peer(const std::vector<uint8_t>& peerBlob, uint8_t outKey[cfg::kAesKeyBytes]) const {
        if (!alg_ || !key_ || peerBlob.empty()) return false;

        BCRYPT_KEY_HANDLE peerKey = nullptr;
        BCRYPT_SECRET_HANDLE secret = nullptr;
        bool ok = false;
        BCryptBuffer kdfBuf{};
        BCryptBufferDesc desc{};
        ULONG got = 0;

        NTSTATUS st = BCryptImportKeyPair(alg_, nullptr, BCRYPT_ECCPUBLIC_BLOB, &peerKey,
            const_cast<PUCHAR>(peerBlob.data()),
            static_cast<ULONG>(peerBlob.size()), 0);
        if (!NT_SUCCESS(st)) goto cleanup;

        st = BCryptSecretAgreement(key_, peerKey, &secret, 0);
        if (!NT_SUCCESS(st)) goto cleanup;

        kdfBuf.BufferType = KDF_HASH_ALGORITHM;
        kdfBuf.pvBuffer = const_cast<wchar_t*>(BCRYPT_SHA256_ALGORITHM);
        kdfBuf.cbBuffer = static_cast<ULONG>((wcslen(BCRYPT_SHA256_ALGORITHM) + 1) * sizeof(wchar_t));

        desc.ulVersion = BCRYPTBUFFER_VERSION;
        desc.cBuffers = 1;
        desc.pBuffers = &kdfBuf;

        st = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc, outKey, cfg::kAesKeyBytes, &got, 0);
        if (!NT_SUCCESS(st) || got != cfg::kAesKeyBytes) goto cleanup;

        ok = true;

    cleanup:
        if (secret) BCryptDestroySecret(secret);
        if (peerKey) BCryptDestroyKey(peerKey);
        return ok;
    }

private:
    void reset() {
        if (key_) { BCryptDestroyKey(key_); key_ = nullptr; }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
        pub_.clear();
    }

    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::vector<uint8_t> pub_{};
};

class EcdsaP256Identity {
public:
    EcdsaP256Identity() = default;
    ~EcdsaP256Identity() { reset(); }

    EcdsaP256Identity(const EcdsaP256Identity&) = delete;
    EcdsaP256Identity& operator=(const EcdsaP256Identity&) = delete;

    bool load_or_create(const std::string& path) {
        reset();
        if (!open_alg()) return false;

        std::ifstream ifs(path, std::ios::binary);
        if (ifs) {
            std::vector<uint8_t> blob((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (!blob.empty()) {
                NTSTATUS st = BCryptImportKeyPair(alg_, nullptr, BCRYPT_ECCPRIVATE_BLOB, &key_, blob.data(), static_cast<ULONG>(blob.size()), 0);
                if (NT_SUCCESS(st)) return export_public_blob();
                reset();
                if (!open_alg()) return false;
            }
        }

        NTSTATUS st = BCryptGenerateKeyPair(alg_, &key_, 256, 0);
        if (!NT_SUCCESS(st)) return false;
        st = BCryptFinalizeKeyPair(key_, 0);
        if (!NT_SUCCESS(st)) return false;
        if (!export_public_blob()) return false;

        ULONG cb = 0;
        st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &cb, 0);
        if (!NT_SUCCESS(st) || cb == 0) return false;
        std::vector<uint8_t> priv(cb);
        st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPRIVATE_BLOB, priv.data(), cb, &cb, 0);
        if (!NT_SUCCESS(st)) return false;
        std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs.write(reinterpret_cast<const char*>(priv.data()), static_cast<std::streamsize>(priv.size()));
        ofs.close();
        return !!ofs;
    }

    const std::vector<uint8_t>& public_blob() const { return pub_; }

    bool public_pin_sha256(std::string& pinHex) const {
        uint8_t digest[32]{};
        if (pub_.empty() || !sha256_bytes(pub_.data(), pub_.size(), digest)) return false;
        pinHex = hex_encode(digest, sizeof(digest));
        return true;
    }

    bool sign_message(const uint8_t* data, size_t len, std::vector<uint8_t>& sig) const {
        if (!key_ || !data) return false;
        uint8_t hash[32]{};
        if (!sha256_bytes(data, len, hash)) return false;
        ULONG cb = 0;
        NTSTATUS st = BCryptSignHash(key_, nullptr, hash, sizeof(hash), nullptr, 0, &cb, 0);
        if (!NT_SUCCESS(st) || cb == 0) return false;
        sig.resize(cb);
        st = BCryptSignHash(key_, nullptr, hash, sizeof(hash), sig.data(), cb, &cb, 0);
        if (!NT_SUCCESS(st)) return false;
        sig.resize(cb);
        return true;
    }

    static bool verify_message(const std::vector<uint8_t>& publicBlob, const uint8_t* data, size_t len, const std::vector<uint8_t>& sig) {
        if (publicBlob.empty() || !data || sig.empty()) return false;
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE key = nullptr;
        uint8_t hash[32]{};
        bool ok = false;

        if (!sha256_bytes(data, len, hash)) goto cleanup;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) goto cleanup;
        if (!NT_SUCCESS(BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, const_cast<PUCHAR>(publicBlob.data()), static_cast<ULONG>(publicBlob.size()), 0))) goto cleanup;
        ok = NT_SUCCESS(BCryptVerifySignature(key, nullptr, hash, sizeof(hash), const_cast<PUCHAR>(sig.data()), static_cast<ULONG>(sig.size()), 0));

    cleanup:
        if (key) BCryptDestroyKey(key);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        return ok;
    }

private:
    bool open_alg() {
        return NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg_, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0));
    }

    bool export_public_blob() {
        ULONG cb = 0;
        NTSTATUS st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0);
        if (!NT_SUCCESS(st) || cb == 0) return false;
        pub_.resize(cb);
        st = BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub_.data(), cb, &cb, 0);
        if (!NT_SUCCESS(st)) return false;
        pub_.resize(cb);
        return true;
    }

    void reset() {
        if (key_) { BCryptDestroyKey(key_); key_ = nullptr; }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
        pub_.clear();
    }

    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::vector<uint8_t> pub_{};
};

class AesGcmSession {
public:
    AesGcmSession() = default;
    ~AesGcmSession() { reset(); }

    AesGcmSession(const AesGcmSession&) = delete;
    AesGcmSession& operator=(const AesGcmSession&) = delete;

    bool init_from_raw_key(const uint8_t key[cfg::kAesKeyBytes]) {
        reset();

        NTSTATUS st = BCryptOpenAlgorithmProvider(&alg_, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (!NT_SUCCESS(st)) return false;

        st = BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)),
            0);
        if (!NT_SUCCESS(st)) return false;

        ULONG cbKeyObj = 0, cb = 0;
        st = BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&cbKeyObj), sizeof(cbKeyObj), &cb, 0);
        if (!NT_SUCCESS(st) || cbKeyObj == 0) return false;

        keyObject_.resize(cbKeyObj);

        st = BCryptGenerateSymmetricKey(alg_, &key_, keyObject_.data(), cbKeyObj,
            const_cast<PUCHAR>(key), cfg::kAesKeyBytes, 0);
        if (!NT_SUCCESS(st)) return false;

        ready_ = true;
        return true;
    }

    bool ready() const { return ready_; }

    bool encrypt(const uint8_t* plain, size_t plainLen,
        const uint8_t nonce[cfg::kNonceBytes],
        std::vector<uint8_t>& cipher,
        uint8_t tag[cfg::kTagBytes],
        const uint8_t* aad = nullptr,
        size_t aadLen = 0) const {
        if (!ready_ || (!plain && plainLen != 0)) return false;
        cipher.assign(plainLen, 0);

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = const_cast<PUCHAR>(nonce);
        info.cbNonce = cfg::kNonceBytes;
        info.pbTag = const_cast<PUCHAR>(tag);
        info.cbTag = cfg::kTagBytes;
        info.pbAuthData = const_cast<PUCHAR>(aad);
        info.cbAuthData = static_cast<ULONG>(aadLen);

        ULONG out = 0;
        NTSTATUS st = BCryptEncrypt(key_, const_cast<PUCHAR>(plain), static_cast<ULONG>(plainLen), &info,
            nullptr, 0, cipher.data(), static_cast<ULONG>(cipher.size()), &out, 0);
        if (!NT_SUCCESS(st)) return false;
        cipher.resize(out);
        return true;
    }

    bool decrypt(const uint8_t* cipher, size_t cipherLen,
        const uint8_t nonce[cfg::kNonceBytes],
        const uint8_t tag[cfg::kTagBytes],
        std::vector<uint8_t>& plain,
        const uint8_t* aad = nullptr,
        size_t aadLen = 0) const {
        if (!ready_ || (!cipher && cipherLen != 0)) return false;
        plain.assign(cipherLen, 0);

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = const_cast<PUCHAR>(nonce);
        info.cbNonce = cfg::kNonceBytes;
        info.pbTag = const_cast<PUCHAR>(tag);
        info.cbTag = cfg::kTagBytes;
        info.pbAuthData = const_cast<PUCHAR>(aad);
        info.cbAuthData = static_cast<ULONG>(aadLen);

        ULONG out = 0;
        NTSTATUS st = BCryptDecrypt(key_, const_cast<PUCHAR>(cipher), static_cast<ULONG>(cipherLen), &info,
            nullptr, 0, plain.data(), static_cast<ULONG>(plain.size()), &out, 0);
        if (!NT_SUCCESS(st)) return false;
        plain.resize(out);
        return true;
    }

private:
    void reset() {
        ready_ = false;
        if (key_) { BCryptDestroyKey(key_); key_ = nullptr; }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
        keyObject_.clear();
    }

    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::vector<uint8_t> keyObject_{};
    bool ready_ = false;
};

struct SecureChannel {
    AesGcmSession txAes;
    AesGcmSession rxAes;
    std::array<uint8_t, 4> txNoncePrefix{};
    std::array<uint8_t, 4> rxNoncePrefix{};
    std::array<uint8_t, 32> txConfirmKey{};
    std::array<uint8_t, 32> rxConfirmKey{};
    std::atomic<uint64_t> sendSeq{ 1 };
    uint64_t recvWindowTop = 0;
    uint64_t recvWindowMask = 0;

    bool accept_recv_sequence(uint64_t seq) {
        if (seq == 0) return false;
        if (recvWindowTop == 0) {
            recvWindowTop = seq;
            recvWindowMask = 1ull;
            return true;
        }
        if (seq > recvWindowTop) {
            const uint64_t delta = seq - recvWindowTop;
            if (delta >= cfg::kReplayWindowSize) {
                // This transport is an ordered TCP record stream. After a large
                // forward jump, any older sequence in the new 64-record window
                // is treated as stale/replayed and rejected fail-closed.
                recvWindowMask = ~0ull;
            }
            else {
                recvWindowMask <<= delta;
                recvWindowMask |= 1ull;
            }
            recvWindowTop = seq;
            return true;
        }
        const uint64_t delta = recvWindowTop - seq;
        if (delta >= cfg::kReplayWindowSize) return false;
        const uint64_t bit = 1ull << delta;
        if (recvWindowMask & bit) return false;
        recvWindowMask |= bit;
        return true;
    }

    bool init_from_shared_secret(const uint8_t shared[cfg::kAesKeyBytes], const uint8_t transcriptHash[32], bool amServer) {
        uint8_t prk[32]{};
        uint8_t c2s[32]{};
        uint8_t s2c[32]{};
        uint8_t c2sNonce[4]{};
        uint8_t s2cNonce[4]{};
        uint8_t cConfirm[32]{};
        uint8_t sConfirm[32]{};
        const bool ok = hkdf_extract_sha256(transcriptHash, 32, shared, cfg::kAesKeyBytes, prk)
            && hkdf_expand_label(prk, "SCOM c2s key", c2s, sizeof(c2s))
            && hkdf_expand_label(prk, "SCOM s2c key", s2c, sizeof(s2c))
            && hkdf_expand_label(prk, "SCOM c2s nonce", c2sNonce, sizeof(c2sNonce))
            && hkdf_expand_label(prk, "SCOM s2c nonce", s2cNonce, sizeof(s2cNonce))
            && hkdf_expand_label(prk, "SCOM client confirm", cConfirm, sizeof(cConfirm))
            && hkdf_expand_label(prk, "SCOM server confirm", sConfirm, sizeof(sConfirm));
        SecureZeroMemory(prk, sizeof(prk));
        if (!ok) {
            SecureZeroMemory(c2s, sizeof(c2s));
            SecureZeroMemory(s2c, sizeof(s2c));
            SecureZeroMemory(cConfirm, sizeof(cConfirm));
            SecureZeroMemory(sConfirm, sizeof(sConfirm));
            return false;
        }

        bool initOk = false;
        if (amServer) {
            initOk = txAes.init_from_raw_key(s2c) && rxAes.init_from_raw_key(c2s);
            std::copy(std::begin(s2cNonce), std::end(s2cNonce), txNoncePrefix.begin());
            std::copy(std::begin(c2sNonce), std::end(c2sNonce), rxNoncePrefix.begin());
            std::copy(std::begin(sConfirm), std::end(sConfirm), txConfirmKey.begin());
            std::copy(std::begin(cConfirm), std::end(cConfirm), rxConfirmKey.begin());
        }
        else {
            initOk = txAes.init_from_raw_key(c2s) && rxAes.init_from_raw_key(s2c);
            std::copy(std::begin(c2sNonce), std::end(c2sNonce), txNoncePrefix.begin());
            std::copy(std::begin(s2cNonce), std::end(s2cNonce), rxNoncePrefix.begin());
            std::copy(std::begin(cConfirm), std::end(cConfirm), txConfirmKey.begin());
            std::copy(std::begin(sConfirm), std::end(sConfirm), rxConfirmKey.begin());
        }

        if (initOk) {
            recvWindowTop = 0;
            recvWindowMask = 0;
            sendSeq.store(1);
        }
        SecureZeroMemory(c2s, sizeof(c2s));
        SecureZeroMemory(s2c, sizeof(s2c));
        SecureZeroMemory(cConfirm, sizeof(cConfirm));
        SecureZeroMemory(sConfirm, sizeof(sConfirm));
        return initOk;
    }

    void clear_confirmation_keys() {
        SecureZeroMemory(txConfirmKey.data(), txConfirmKey.size());
        SecureZeroMemory(rxConfirmKey.data(), rxConfirmKey.size());
    }
};

static size_t queued_wire_bytes_for_payload_size(uint32_t payloadSize) {
    return sizeof(RecordHeader) + cfg::kNonceBytes + cfg::kTagBytes + sizeof(PacketHeader) + static_cast<size_t>(payloadSize);
}

static bool send_blob(SOCKET s, const std::vector<uint8_t>& blob) {
    const uint32_t n = static_cast<uint32_t>(blob.size());
    return send_all(s, &n, sizeof(n)) && (n == 0 || send_all(s, blob.data(), blob.size()));
}

static bool recv_blob(SOCKET s, std::vector<uint8_t>& blob, uint32_t maxLen = 4096) {
    uint32_t n = 0;
    if (!recv_all(s, &n, sizeof(n))) return false;
    if (n > maxLen) return false;
    blob.resize(n);
    return n == 0 || recv_all(s, blob.data(), blob.size());
}

static bool send_key_confirmation(SOCKET s, const uint8_t key[32], const uint8_t transcriptHash[32], const char* label) {
    std::vector<uint8_t> material;
    build_key_confirmation_material(transcriptHash, label, material);
    uint8_t tag[32]{};
    const bool ok = hmac_sha256(key, 32, material.data(), material.size(), tag);
    if (!ok) return false;
    return send_blob(s, std::vector<uint8_t>(tag, tag + sizeof(tag)));
}

static bool recv_and_verify_key_confirmation(SOCKET s, const uint8_t key[32], const uint8_t transcriptHash[32], const char* label) {
    std::vector<uint8_t> got;
    if (!recv_blob(s, got, 64) || got.size() != 32) return false;
    std::vector<uint8_t> material;
    build_key_confirmation_material(transcriptHash, label, material);
    uint8_t expect[32]{};
    if (!hmac_sha256(key, 32, material.data(), material.size(), expect)) return false;
    return secure_equal_bytes(got.data(), expect, sizeof(expect));
}

static bool server_handshake(SOCKET s, SecureChannel& chan, const EcdsaP256Identity& identity) {
    EcdhP256 me;
    if (!me.generate()) return false;

    std::vector<uint8_t> clientPub;
    if (!recv_blob(s, clientPub) || clientPub.empty()) return false;

    std::vector<uint8_t> transcript;
    build_handshake_transcript(clientPub, me.public_blob(), transcript);
    std::vector<uint8_t> signature;
    if (!identity.sign_message(transcript.data(), transcript.size(), signature)) return false;

    if (!send_blob(s, me.public_blob())) return false;
    if (!send_blob(s, identity.public_blob())) return false;
    if (!send_blob(s, signature)) return false;

    uint8_t transcriptHash[32]{};
    if (!sha256_bytes(transcript.data(), transcript.size(), transcriptHash)) return false;

    uint8_t rawKey[cfg::kAesKeyBytes]{};
    const bool ok = me.derive_key_from_peer(clientPub, rawKey)
        && chan.init_from_shared_secret(rawKey, transcriptHash, true)
        && send_key_confirmation(s, chan.txConfirmKey.data(), transcriptHash, "server")
        && recv_and_verify_key_confirmation(s, chan.rxConfirmKey.data(), transcriptHash, "client");
    SecureZeroMemory(rawKey, sizeof(rawKey));
    SecureZeroMemory(transcriptHash, sizeof(transcriptHash));
    chan.clear_confirmation_keys();
    return ok;
}

static bool client_handshake(SOCKET s, SecureChannel& chan, const std::string& host, uint16_t port, const std::string& expectedPinHex, std::string& outSeenPinHex) {
    EcdhP256 me;
    if (!me.generate()) return false;

    if (!send_blob(s, me.public_blob())) return false;

    std::vector<uint8_t> serverPub;
    std::vector<uint8_t> identityPub;
    std::vector<uint8_t> signature;
    if (!recv_blob(s, serverPub) || serverPub.empty()) return false;
    if (!recv_blob(s, identityPub) || identityPub.empty()) return false;
    if (!recv_blob(s, signature) || signature.empty()) return false;

    uint8_t pinDigest[32]{};
    if (!sha256_bytes(identityPub.data(), identityPub.size(), pinDigest)) return false;
    outSeenPinHex = hex_encode(pinDigest, sizeof(pinDigest));

    const std::string storedPin = lookup_known_pin(host, port);
    std::string requiredPin = expectedPinHex.empty() ? storedPin : expectedPinHex;
    const bool firstSeen = requiredPin.empty();
    if (!requiredPin.empty()) {
        uint8_t required[32]{};
        if (!hex_decode_exact(requiredPin, required, sizeof(required))) return false;
        if (!secure_equal_bytes(required, pinDigest, sizeof(required))) return false;
    }

    std::vector<uint8_t> transcript;
    build_handshake_transcript(me.public_blob(), serverPub, transcript);
    if (!EcdsaP256Identity::verify_message(identityPub, transcript.data(), transcript.size(), signature)) return false;

    if (firstSeen) {
        if (!update_known_pin(host, port, outSeenPinHex)) return false;
        log_line("trusted first seen server pin " + outSeenPinHex + " for " + make_pin_key(host, port));
    }
    else if (!expectedPinHex.empty() && storedPin != outSeenPinHex) {
        update_known_pin(host, port, outSeenPinHex);
    }

    uint8_t transcriptHash[32]{};
    if (!sha256_bytes(transcript.data(), transcript.size(), transcriptHash)) return false;

    uint8_t rawKey[cfg::kAesKeyBytes]{};
    const bool ok = me.derive_key_from_peer(serverPub, rawKey)
        && chan.init_from_shared_secret(rawKey, transcriptHash, false)
        && recv_and_verify_key_confirmation(s, chan.rxConfirmKey.data(), transcriptHash, "server")
        && send_key_confirmation(s, chan.txConfirmKey.data(), transcriptHash, "client");
    SecureZeroMemory(rawKey, sizeof(rawKey));
    SecureZeroMemory(transcriptHash, sizeof(transcriptHash));
    chan.clear_confirmation_keys();
    return ok;
}

static bool secure_send_packet(SOCKET s, SecureChannel& chan, uint32_t type, const void* payload, uint32_t payloadSize) {
    if (!chan.txAes.ready()) return false;
    if (payloadSize > cfg::kMaxPlainPayload) return false;

    const uint64_t seq = chan.sendSeq.fetch_add(1);

    PacketHeader hdr{};
    hdr.magic = cfg::kMagic;
    hdr.version = cfg::kVersion;
    hdr.type = type;
    hdr.sequence = seq;
    hdr.payloadSize = payloadSize;

    std::vector<uint8_t> plain(sizeof(PacketHeader) + payloadSize);
    std::memcpy(plain.data(), &hdr, sizeof(hdr));
    if (payloadSize && payload) std::memcpy(plain.data() + sizeof(hdr), payload, payloadSize);

    uint8_t nonce[cfg::kNonceBytes]{};
    uint8_t tag[cfg::kTagBytes]{};
    make_nonce_from_sequence(chan.txNoncePrefix.data(), seq, nonce);

    std::vector<uint8_t> cipher;
    if (!chan.txAes.encrypt(plain.data(), plain.size(), nonce, cipher, tag)) return false;

    RecordHeader rh{};
    rh.sequence = seq;
    rh.cipherSize = static_cast<uint32_t>(cipher.size());

    return send_all(s, &rh, sizeof(rh)) &&
        send_all(s, tag, sizeof(tag)) &&
        send_all(s, cipher.data(), cipher.size());
}

static bool secure_recv_packet(SOCKET s, SecureChannel& chan, PacketHeader& hdrOut, std::vector<uint8_t>& payloadOut) {
    RecordHeader rh{};
    if (!recv_all(s, &rh, sizeof(rh))) return false;
    if (rh.cipherSize == 0 || rh.cipherSize > cfg::kMaxCipherPayload) return false;

    uint8_t tag[cfg::kTagBytes]{};
    if (!recv_all(s, tag, sizeof(tag))) return false;

    std::vector<uint8_t> cipher(rh.cipherSize);
    if (!recv_all(s, cipher.data(), cipher.size())) return false;

    uint8_t nonce[cfg::kNonceBytes]{};
    make_nonce_from_sequence(chan.rxNoncePrefix.data(), rh.sequence, nonce);

    std::vector<uint8_t> plain;
    if (!chan.rxAes.decrypt(cipher.data(), cipher.size(), nonce, tag, plain)) return false;
    if (plain.size() < sizeof(PacketHeader)) return false;

    std::memcpy(&hdrOut, plain.data(), sizeof(PacketHeader));
    if (hdrOut.magic != cfg::kMagic || hdrOut.version != cfg::kVersion) return false;
    if (hdrOut.sequence != rh.sequence) return false;
    if (hdrOut.payloadSize != plain.size() - sizeof(PacketHeader)) return false;

    if (!chan.accept_recv_sequence(hdrOut.sequence)) return false;

    payloadOut.resize(hdrOut.payloadSize);
    if (hdrOut.payloadSize) std::memcpy(payloadOut.data(), plain.data() + sizeof(PacketHeader), hdrOut.payloadSize);
    return true;
}

struct TransferSink {
    std::FILE* fp = nullptr;
    uint64_t total = 0;
    uint64_t nextOffset = 0;
    std::string name;
    std::string originalName;
    std::array<uint8_t, 32> macKey{};
};

static void cleanup_transfer_map(std::unordered_map<uint64_t, TransferSink>& transfers) {
    for (auto& kv : transfers) {
        if (kv.second.fp) {
            std::fclose(kv.second.fp);
            kv.second.fp = nullptr;
        }
    }
    transfers.clear();
}

struct TokenBucket {
    double tokens = 0.0;
    double ratePerSec = 0.0;
    double capacity = 0.0;
    std::chrono::steady_clock::time_point lastRefill = std::chrono::steady_clock::now();

    void configure(double rate, double cap) {
        ratePerSec = rate;
        capacity = cap;
        tokens = cap;
        lastRefill = std::chrono::steady_clock::now();
    }

    bool allow(double cost) {
        const auto now = std::chrono::steady_clock::now();
        const double elapsed = std::chrono::duration<double>(now - lastRefill).count();
        lastRefill = now;
        tokens = std::min(capacity, tokens + elapsed * ratePerSec);
        if (tokens + 1e-9 < cost) return false;
        tokens -= cost;
        return true;
    }
};

struct RoomRateState {
    TokenBucket fileBytes;
};

struct RuntimeStats {
    std::atomic<uint64_t> messagesReceived{ 0 };
    std::atomic<uint64_t> messagesRelayed{ 0 };
    std::atomic<uint64_t> messageBytesReceived{ 0 };
    std::atomic<uint64_t> messageBytesRelayed{ 0 };
    std::atomic<uint64_t> filesStarted{ 0 };
    std::atomic<uint64_t> filesCompleted{ 0 };
    std::atomic<uint64_t> fileChunksRelayed{ 0 };
    std::atomic<uint64_t> fileBytesRelayed{ 0 };
    std::atomic<uint64_t> rateLimitedEvents{ 0 };
    std::atomic<uint64_t> authFailures{ 0 };
    std::atomic<uint64_t> statusRequests{ 0 };
    std::atomic<uint64_t> largestMessageBytes{ 0 };
    std::atomic<uint64_t> largestFileBytes{ 0 };

    void observe_largest(std::atomic<uint64_t>& target, uint64_t value) {
        uint64_t cur = target.load();
        while (value > cur && !target.compare_exchange_weak(cur, value)) {}
    }
};

struct QueuedPacket {
    uint32_t type = 0;
    std::vector<uint8_t> payload;
};

struct PeerState {
    SOCKET sock = INVALID_SOCKET;
    sockaddr_in remoteAddr{};
    std::string name;
    std::string room;
    std::string nodeId;
    std::string nodeDisplayName;
    std::string proxiedByNodeId;
    ConnectionRole role = ROLE_UNKNOWN;
    SecureChannel chan;
    std::mutex sendMtx;
    std::mutex rateMtx;
    std::mutex queueMtx;
    std::condition_variable queueCv;
    std::deque<QueuedPacket> sendQueue;
    size_t queuedBytes = 0;
    std::thread sendThread;
    std::atomic<bool> sendStop{ false };
    TokenBucket msgRate;
    TokenBucket fileRate;
    std::atomic<bool> alive{ true };
    std::atomic<bool> authenticated{ false };

    PeerState() {
        msgRate.configure(static_cast<double>(cfg::kMsgRatePerSec), static_cast<double>(cfg::kMsgBurst));
        fileRate.configure(static_cast<double>(cfg::kClientFileBytesPerSec), static_cast<double>(cfg::kClientFileBurstBytes));
    }
};

struct NodeRecord {
    std::string nodeId;
    std::string token;
    std::string displayName;
    bool online = false;
    uint64_t lastSeenEpoch = 0;
    std::string lastIp;
};

struct BrowserChatMessage {
    uint64_t id = 0;
    std::string from;
    std::string text;
    uint64_t ts = 0;
};

struct BrowserSession {
    std::string token;
    std::string room;
    std::string name;
    uint64_t lastSeenEpoch = 0;
    TokenBucket msgRate;

    BrowserSession() {
        msgRate.configure(static_cast<double>(cfg::kMsgRatePerSec), static_cast<double>(cfg::kMsgBurst));
    }
};

class HubServer {
public:
    HubServer(uint16_t hubPort, uint16_t httpPort)
        : hubPort_(hubPort), httpPort_(httpPort) {}

    ~HubServer() { stop(); }

    bool start() {
        stopRequested_ = false;

        if (!identity_.load_or_create(server_identity_path())) return false;
        if (!identity_.public_pin_sha256(serverPinHex_)) return false;
        log_line("server identity pin: " + serverPinHex_);

        if (!load_or_create_admin_token()) return false;
        load_approved_nodes();
        log_line("admin token file: " + admin_token_path());

        listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenSock_ == INVALID_SOCKET) return false;

        int one = 1;
        setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(hubPort_);
        addr.sin_addr.s_addr = INADDR_ANY;

        if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        if (listen(listenSock_, 64) != 0) return false;

        httpSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (httpSock_ == INVALID_SOCKET) return false;
        setsockopt(httpSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

        sockaddr_in haddr{};
        haddr.sin_family = AF_INET;
        haddr.sin_port = htons(httpPort_);
        haddr.sin_addr.s_addr = INADDR_ANY;
        if (bind(httpSock_, reinterpret_cast<sockaddr*>(&haddr), sizeof(haddr)) != 0) return false;
        if (listen(httpSock_, 16) != 0) return false;

        acceptThread_ = std::thread([this] { accept_loop(); });
        httpThread_ = std::thread([this] { http_loop(); });
        heartbeatThread_ = std::thread([this] { heartbeat_loop(); });

        log_line("authority relay listening on TCP " + std::to_string(hubPort_) + ", HTTP " + std::to_string(httpPort_));
        return true;
    }

    void stop() {
        if (stopRequested_.exchange(true)) return;

        close_socket_quiet(listenSock_);
        close_socket_quiet(httpSock_);

        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            for (auto& kv : peers_) {
                close_socket_quiet(kv.second->sock);
                kv.second->alive = false;
            }
        }

        if (acceptThread_.joinable()) acceptThread_.join();
        if (httpThread_.joinable()) httpThread_.join();
        if (heartbeatThread_.joinable()) heartbeatThread_.join();

        join_worker_threads(sessionThreads_, sessionThreadsMtx_);
        join_worker_threads(httpClientThreads_, httpClientThreadsMtx_);

        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            peers_.clear();
            rooms_.clear();
        }
    }

private:
    void join_worker_threads(std::vector<std::thread>& vec, std::mutex& mtx) {
        std::lock_guard<std::mutex> lock(mtx);
        for (auto& t : vec) {
            if (t.joinable()) t.join();
        }
        vec.clear();
    }

    void accept_loop() {
        while (!stopRequested_) {
            sockaddr_in clientAddr{};
            int len = sizeof(clientAddr);
            SOCKET s = accept(listenSock_, reinterpret_cast<sockaddr*>(&clientAddr), &len);
            if (s == INVALID_SOCKET) {
                if (!stopRequested_) std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            apply_socket_options(s);
            auto peer = std::make_shared<PeerState>();
            peer->sock = s;
            peer->remoteAddr = clientAddr;

            std::lock_guard<std::mutex> lock(sessionThreadsMtx_);
            sessionThreads_.emplace_back(&HubServer::client_session, this, peer);
        }
    }

    void http_loop() {
        while (!stopRequested_) {
            sockaddr_in clientAddr{};
            int len = sizeof(clientAddr);
            SOCKET s = accept(httpSock_, reinterpret_cast<sockaddr*>(&clientAddr), &len);
            if (s == INVALID_SOCKET) {
                if (!stopRequested_) std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            std::lock_guard<std::mutex> lock(httpClientThreadsMtx_);
            httpClientThreads_.emplace_back([this, s] { handle_http_client(s); });
        }
    }

    void heartbeat_loop() {
        while (!stopRequested_) {
            std::this_thread::sleep_for(std::chrono::milliseconds(cfg::kHeartbeatMs));
            std::vector<std::shared_ptr<PeerState>> snapshot;
            {
                std::lock_guard<std::mutex> lock(peersMtx_);
                for (auto& kv : peers_) snapshot.push_back(kv.second);
            }
            for (auto& p : snapshot) {
                if (!p->alive.load()) continue;
                enqueue_peer_packet(p, PKT_PING, nullptr, 0);
            }
            const uint64_t now = unix_time_now();
            std::lock_guard<std::mutex> webLock(webMtx_);
            for (auto it = webSessions_.begin(); it != webSessions_.end();) {
                if (now > it->second.lastSeenEpoch + 3600) it = webSessions_.erase(it);
                else ++it;
            }
        }
    }


    uint64_t unix_time_now() const {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }

    bool load_or_create_admin_token() {
        std::ifstream ifs(admin_token_path(), std::ios::binary);
        if (ifs) {
            std::getline(ifs, adminToken_);
            adminToken_ = trim_copy(adminToken_);
            if (!adminToken_.empty()) return true;
        }
        uint8_t bytes[24]{};
        if (!random_bytes(bytes, sizeof(bytes))) return false;
        adminToken_ = hex_encode(bytes, sizeof(bytes));
        std::ofstream ofs(admin_token_path(), std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs << adminToken_ << "\n";
        return !!ofs;
    }

    void load_approved_nodes() {
        std::lock_guard<std::mutex> lock(nodesMtx_);
        approvedNodes_.clear();
        std::ifstream ifs(approved_nodes_path(), std::ios::binary);
        if (!ifs) return;
        std::string line;
        while (std::getline(ifs, line)) {
            line = trim_copy(line);
            if (line.empty() || line[0] == '#') continue;
            std::istringstream iss(line);
            NodeRecord r{};
            if (!(iss >> r.nodeId >> r.token)) continue;
            std::getline(iss, r.displayName);
            r.displayName = trim_copy(r.displayName);
            approvedNodes_[r.nodeId] = r;
        }
    }

    bool save_approved_nodes() {
        std::lock_guard<std::mutex> lock(nodesMtx_);
        const std::string path = approved_nodes_path();
        const std::string tmp = path + ".tmp";
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        for (const auto& kv : approvedNodes_) {
            ofs << kv.second.nodeId << ' ' << kv.second.token << ' ' << kv.second.displayName << "\n";
        }
        ofs.close();
        if (!ofs) return false;
        DeleteFileA(path.c_str());
        return MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) != 0;
    }

    bool approve_node_from_admin(const std::string& nodeId, const std::string& token, const std::string& displayName) {
        if (nodeId.empty() || nodeId.size() > cfg::kMaxNodeIdLen) return false;
        if (token.empty() || token.size() > cfg::kMaxNodeTokenLen) return false;
        NodeRecord rec{};
        rec.nodeId = nodeId;
        rec.token = token;
        rec.displayName = displayName.empty() ? nodeId : displayName;
        {
            std::lock_guard<std::mutex> lock(nodesMtx_);
            auto it = approvedNodes_.find(nodeId);
            if (it != approvedNodes_.end()) {
                rec.online = it->second.online;
                rec.lastSeenEpoch = it->second.lastSeenEpoch;
                rec.lastIp = it->second.lastIp;
            }
            approvedNodes_[nodeId] = rec;
        }
        return save_approved_nodes();
    }

    bool allow_message_rate(const std::shared_ptr<PeerState>& peer, size_t msgBytes) {
        std::lock_guard<std::mutex> lock(peer->rateMtx);
        if (!peer->msgRate.allow(1.0)) {
            stats_.rateLimitedEvents.fetch_add(1);
            log_warn("message rate limit exceeded for " + (peer->name.empty() ? std::string("(unnamed)") : peer->name));
            send_system_notice(peer, "message rate limit exceeded");
            return false;
        }
        stats_.observe_largest(stats_.largestMessageBytes, static_cast<uint64_t>(msgBytes));
        return true;
    }

    bool allow_file_rate(const std::shared_ptr<PeerState>& peer, const std::string& room, size_t chunkBytes) {
        {
            std::lock_guard<std::mutex> lock(peer->rateMtx);
            if (!peer->fileRate.allow(static_cast<double>(chunkBytes))) {
                stats_.rateLimitedEvents.fetch_add(1);
                log_warn("client file rate limit exceeded for " + (peer->name.empty() ? std::string("(unnamed)") : peer->name));
                send_system_notice(peer, "file rate limit exceeded for client");
                return false;
            }
        }

        bool roomAllowed = true;
        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            auto& rr = roomRates_[room];
            if (rr.fileBytes.capacity <= 0.0) {
                rr.fileBytes.configure(static_cast<double>(cfg::kRoomFileBytesPerSec), static_cast<double>(cfg::kRoomFileBurstBytes));
            }
            roomAllowed = rr.fileBytes.allow(static_cast<double>(chunkBytes));
        }

        if (!roomAllowed) {
            stats_.rateLimitedEvents.fetch_add(1);
            log_warn("room file rate limit exceeded in room " + room);
            send_system_notice(peer, "file rate limit exceeded for room");
            return false;
        }
        return true;
    }

    bool enqueue_peer_packet(const std::shared_ptr<PeerState>& peer, uint32_t type, const void* data, uint32_t size) {
        if (!peer || !peer->alive.load()) return false;
        if (size > cfg::kMaxPlainPayload) return false;
        QueuedPacket qp{};
        qp.type = type;
        if (size && data) {
            qp.payload.resize(size);
            std::memcpy(qp.payload.data(), data, size);
        }
        const size_t reserveBytes = queued_wire_bytes_for_payload_size(static_cast<uint32_t>(qp.payload.size()));
        {
            std::lock_guard<std::mutex> lock(peer->queueMtx);
            if (peer->queuedBytes + reserveBytes > cfg::kPeerSendQueueHighWaterBytes) {
                stats_.rateLimitedEvents.fetch_add(1);
                log_warn("peer send queue high-water exceeded for " + (peer->name.empty() ? std::string("(unnamed)") : peer->name));
                peer->alive = false;
                shutdown(peer->sock, SD_BOTH);
                return false;
            }
            peer->queuedBytes += reserveBytes;
            peer->sendQueue.emplace_back(std::move(qp));
        }
        peer->queueCv.notify_one();
        return true;
    }

    void peer_send_loop(const std::shared_ptr<PeerState>& peer) {
        for (;;) {
            QueuedPacket qp{};
            {
                std::unique_lock<std::mutex> lock(peer->queueMtx);
                peer->queueCv.wait(lock, [&] { return peer->sendStop.load() || !peer->sendQueue.empty(); });
                if (peer->sendQueue.empty()) {
                    if (peer->sendStop.load()) break;
                    continue;
                }
                qp = std::move(peer->sendQueue.front());
                peer->sendQueue.pop_front();
                const size_t releaseBytes = queued_wire_bytes_for_payload_size(static_cast<uint32_t>(qp.payload.size()));
                peer->queuedBytes = (releaseBytes > peer->queuedBytes) ? 0 : (peer->queuedBytes - releaseBytes);
            }
            if (!peer->alive.load() || peer->sock == INVALID_SOCKET) break;
            if (!secure_send_packet(peer->sock, peer->chan, qp.type,
                qp.payload.empty() ? nullptr : qp.payload.data(),
                static_cast<uint32_t>(qp.payload.size()))) {
                peer->alive = false;
                shutdown(peer->sock, SD_BOTH);
                break;
            }
        }
    }

    std::string render_status_json() {
        std::ostringstream oss;
        size_t peerCount = 0;
        size_t roomCount = 0;
        std::vector<std::pair<std::string, size_t>> rooms;
        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            peerCount = peers_.size();
            roomCount = rooms_.size();
            for (const auto& kv : rooms_) rooms.push_back({ kv.first, kv.second.size() });
        }

        std::vector<NodeRecord> nodes;
        size_t onlineNodes = 0;
        {
            std::lock_guard<std::mutex> lock(nodesMtx_);
            for (const auto& kv : approvedNodes_) {
                nodes.push_back(kv.second);
                if (kv.second.online) ++onlineNodes;
            }
        }

        oss << "{";
        const uint64_t msgRecv = stats_.messagesReceived.load();
        const uint64_t msgRelay = stats_.messagesRelayed.load();
        const uint64_t msgBytesRecv = stats_.messageBytesReceived.load();
        const uint64_t msgBytesRelay = stats_.messageBytesRelayed.load();
        const uint64_t fileChunksRelay = stats_.fileChunksRelayed.load();
        const uint64_t fileBytesRelay = stats_.fileBytesRelayed.load();
        const uint64_t filesStarted = stats_.filesStarted.load();
        const uint64_t filesCompleted = stats_.filesCompleted.load();
        const uint64_t rateLimited = stats_.rateLimitedEvents.load();

        oss << "\"product\":\"SecureComm Authority\",";
        oss << "\"serverPin\":\"" << json_escape(serverPinHex_) << "\",";
        oss << "\"relayMode\":\"central-relay\",";
        oss << "\"peerCount\":" << peerCount << ",";
        oss << "\"roomCount\":" << roomCount << ",";
        oss << "\"onlineNodes\":" << onlineNodes << ",";
        oss << "\"stats\":{"
            << "\"messagesReceived\":" << msgRecv << ","
            << "\"messagesRelayed\":" << msgRelay << ","
            << "\"messageBytesReceived\":" << msgBytesRecv << ","
            << "\"messageBytesRelayed\":" << msgBytesRelay << ","
            << "\"filesStarted\":" << filesStarted << ","
            << "\"filesCompleted\":" << filesCompleted << ","
            << "\"fileChunksRelayed\":" << fileChunksRelay << ","
            << "\"fileBytesRelayed\":" << fileBytesRelay << ","
            << "\"largestMessageBytes\":" << stats_.largestMessageBytes.load() << ","
            << "\"largestFileBytes\":" << stats_.largestFileBytes.load() << ","
            << "\"rateLimitedEvents\":" << rateLimited << ","
            << "\"authFailures\":" << stats_.authFailures.load() << ","
            << "\"statusRequests\":" << stats_.statusRequests.load()
            << "},";
        oss << "\"rooms\":[";
        for (size_t i = 0; i < rooms.size(); ++i) {
            if (i) oss << ",";
            oss << "{\"id\":\"" << json_escape(rooms[i].first) << "\",\"members\":" << rooms[i].second << "}";
        }
        oss << "],";
        oss << "\"nodes\":[";
        for (size_t i = 0; i < nodes.size(); ++i) {
            const auto& n = nodes[i];
            if (i) oss << ",";
            oss << "{"
                << "\"nodeId\":\"" << json_escape(n.nodeId) << "\","
                << "\"displayName\":\"" << json_escape(n.displayName) << "\","
                << "\"online\":" << (n.online ? "true" : "false") << ","
                << "\"lastSeen\":" << n.lastSeenEpoch << ","
                << "\"lastIp\":\"" << json_escape(n.lastIp) << "\""
                << "}";
        }
        oss << "]";
        oss << "}";
        return oss.str();
    }

    std::string render_home_page() {
        std::ostringstream oss;
        oss << R"HTML(<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecureComm Authority</title>
<style>
:root{--bg:#f8fafc;--card:#fff;--text:#0f172a;--muted:#475569;--line:#e2e8f0;--dark:#0f172a}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:linear-gradient(180deg,#f8fafc,#fff);color:var(--text)}
.wrap{max-width:1180px;margin:0 auto;padding:0 20px}.hero{padding:48px 0 24px}.nav{display:flex;justify-content:space-between;align-items:center;padding:18px 0}
.logo{font-weight:700;font-size:20px}.pill{display:inline-block;padding:8px 14px;border-radius:999px;background:#0f172a;color:#fff;font-size:13px}
.grid{display:grid;gap:18px}.hero-grid{grid-template-columns:1.15fr .85fr}.card{background:var(--card);border:1px solid var(--line);border-radius:26px;box-shadow:0 10px 30px rgba(15,23,42,.06)}
.card .pad{padding:22px}.title{font-size:48px;line-height:1.06;font-weight:700;max-width:780px;margin:14px 0}
.lead{font-size:18px;line-height:1.8;color:var(--muted);max-width:760px}
.stats{grid-template-columns:repeat(4,1fr);margin-top:20px}.stat{padding:18px}.stat b{display:block;font-size:28px}.stat span{color:var(--muted);font-size:14px}
.join label,.approve label{display:block;font-size:14px;margin:0 0 8px;color:var(--muted)} input{width:100%;padding:13px 14px;border-radius:16px;border:1px solid var(--line);font-size:15px}
button{border:0;border-radius:16px;padding:13px 16px;background:var(--dark);color:#fff;font-weight:600;cursor:pointer} button.alt{background:#fff;color:#0f172a;border:1px solid var(--line)}
.section{padding:22px 0 48px}.two{grid-template-columns:repeat(2,1fr)} .three{grid-template-columns:repeat(3,1fr)}
.list{display:flex;flex-direction:column;gap:12px}.row{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:14px 16px;border:1px solid var(--line);border-radius:18px;background:#fff}
.muted{color:var(--muted)} .badge{padding:6px 10px;border-radius:999px;background:#ecfeff;color:#155e75;font-size:12px}
.footer{padding:30px 0;color:var(--muted);font-size:14px}
.code{font-family:Consolas,monospace;font-size:13px;background:#f8fafc;padding:3px 8px;border-radius:8px;border:1px solid var(--line)}
.small{font-size:13px;color:var(--muted)} .ok{color:#166534}.warn{color:#92400e}
@media(max-width:900px){.hero-grid,.two,.three,.stats{grid-template-columns:1fr}.title{font-size:34px}}
</style></head><body>
<div class="wrap">
  <div class="nav"><div class="logo">SecureComm Authority</div><div class="pill">Relay-only privacy mode</div></div>
  <section class="hero">
    <div class="grid hero-grid">
      <div>
        <div class="pill">Single Windows service • central auth • embedded website</div>
        <div class="title">Users join by room ID and password while all room traffic is relayed through this authority.</div>
        <div class="lead">That means users do not connect directly to each other, so peers cannot see each other's IP addresses. Self-hosted edge nodes can authenticate against this authority and appear in the control plane, while the authority remains the trust anchor.</div>
        <div class="grid stats">
          <div class="card stat"><b id="statPeers">0</b><span>Active peers</span></div>
          <div class="card stat"><b id="statRooms">0</b><span>Rooms</span></div>
          <div class="card stat"><b id="statNodes">0</b><span>Online nodes</span></div>
          <div class="card stat"><b id="statMode">relay</b><span>Transport mode</span></div>
        </div>
      </div>
      <div class="card join"><div class="pad">
        <h3 style="margin:0 0 16px">Client quick start</h3>
        <label>Authority host</label><input id="host" value="127.0.0.1">
        <div style="height:12px"></div>
        <label>Room ID</label><input id="room" value="main">
        <div style="height:12px"></div>
        <label>Password</label><input id="pass" value="changeme">
        <div style="height:12px"></div>
        <label>Name</label><input id="name" value="Ben">
        <div style="height:16px"></div>
        <button onclick="copyClient()">Copy client command</button>
        <div class="small" id="clientCmd" style="margin-top:12px"></div>
      </div></div>
    </div>
  </section>

  <section class="section">
    <div class="grid two">
      <div class="card"><div class="pad">
        <h3 style="margin-top:0">Authority identity</h3>
        <div class="small">Pin this fingerprint in strict mode clients.</div>
        <div class="row" style="margin-top:14px"><div>Server pin</div><div class="code" id="serverPin">loading...</div></div>
        <div class="row"><div>Client mode</div><div class="badge">ECDH + AES-GCM + pinning</div></div>
        <div class="row"><div>User privacy</div><div class="badge">Peers hidden behind relay</div></div>
      </div></div>

      <div class="card approve"><div class="pad">
        <h3 style="margin-top:0">Approve a self-hosted node</h3>
        <div class="small">Use the admin token from )HTML" << admin_token_path() << R"HTML( to add a node that can authenticate to this authority.</div>
        <div style="height:14px"></div>
        <label>Admin token</label><input id="adminToken" placeholder="paste admin token">
        <div style="height:10px"></div>
        <label>Node ID</label><input id="nodeId" placeholder="edge-sydney-01">
        <div style="height:10px"></div>
        <label>Node token</label><input id="nodeTok" placeholder="long shared secret">
        <div style="height:10px"></div>
        <label>Display name</label><input id="nodeName" placeholder="Sydney Edge 01">
        <div style="height:14px"></div>
        <button onclick="approveNode()">Approve node</button>
        <div id="approveResult" class="small" style="margin-top:12px"></div>
      </div></div>
    </div>
  </section>

  <section class="section">
    <div class="grid two">
      <div class="card"><div class="pad">
        <h3 style="margin-top:0">Approved nodes</h3>
        <div id="nodes" class="list"><div class="small">Loading nodes...</div></div>
      </div></div>
      <div class="card"><div class="pad">
        <h3 style="margin-top:0">Rooms</h3>
        <div id="rooms" class="list"><div class="small">Loading rooms...</div></div>
      </div></div>
    </div>
  </section>

  <section class="section">
    <div class="card"><div class="pad">
      <h3 style="margin-top:0">CLI examples</h3>
      <div class="list">
        <div class="row"><div>Authority</div><div class="code">securecomm_platform_single.exe authority 9000 8080</div></div>
        <div class="row"><div>Client</div><div class="code">securecomm_platform_single.exe client 127.0.0.1 9000 main changeme Ben</div></div>
        <div class="row"><div>Strict pin client</div><div class="code">securecomm_platform_single.exe client 127.0.0.1 9000 main changeme Ben --pin &lt;server-pin&gt;</div></div>
        <div class="row"><div>Edge node</div><div class="code">securecomm_platform_single.exe edge 127.0.0.1 9000 edge-sydney-01 node-secret Sydney-Edge --pin &lt;server-pin&gt;</div></div>
        <div class="row"><div>Home relay node</div><div class="code">securecomm_platform_single.exe node 203.0.113.10 9000 9001 edge-sydney-01 node-secret Sydney-Edge --pin &lt;server-pin&gt;</div></div>
      </div>
    </div></div>
  </section>

  <section class="section">
    <div class="card"><div class="pad">
      <h3 style="margin-top:0">Join a room from your browser</h3>
      <div class="small">This built-in browser chat uses the same room ID and password flow as the native client so people can jump into a room from the website.</div>
      <div style="height:14px"></div>
      <div class="row" style="gap:10px;align-items:flex-end;flex-wrap:wrap">
        <div style="flex:1;min-width:160px"><label>Room ID</label><input id="webRoom" value="main"></div>
        <div style="flex:1;min-width:160px"><label>Password</label><input id="webPass" value="changeme"></div>
        <div style="flex:1;min-width:160px"><label>Name</label><input id="webName" value="WebGuest"></div>
      </div>
      <div style="height:12px"></div>
      <div class="row" style="gap:10px;justify-content:flex-start;flex-wrap:wrap">
        <button onclick="browserJoin()">Join room in browser</button>
        <button onclick="browserLeave()">Leave</button>
        <div id="browserState" class="small">Not joined.</div>
      </div>
      <div style="height:14px"></div>
      <div id="browserChatLog" class="list" data-empty="1" style="max-height:320px;overflow:auto"><div class="small">Join a room to start chatting.</div></div>
      <div style="height:12px"></div>
      <div class="row" style="gap:10px;align-items:flex-end;flex-wrap:wrap">
        <div style="flex:1"><label>Message</label><input id="browserMessage" placeholder="Type a message and press Send"></div>
        <button onclick="browserSend()">Send</button>
      </div>
    </div></div>
  </section>

  <div class="footer">This embedded site is intentionally simple and deployable from the same single executable. For production web security, place it behind HTTPS.</div>
</div>
<script>

let browserSession = '';
let browserLastId = 0;
let browserPollHandle = null;
function browserAddLine(from, text){
  const log = document.getElementById('browserChatLog');
  if (!log) return;
  if (log.dataset.empty !== '0') {
    log.innerHTML = '';
    log.dataset.empty = '0';
  }
  const row = document.createElement('div');
  row.className = 'row';
  row.innerHTML = `<div><b>${from}</b><div class="small">${text}</div></div>`;
  log.appendChild(row);
  log.scrollTop = log.scrollHeight;
}
async function browserJoin(){
  const body = new URLSearchParams({
    room: document.getElementById('webRoom').value || document.getElementById('room').value || 'main',
    password: document.getElementById('webPass').value || document.getElementById('pass').value || 'changeme',
    name: document.getElementById('webName').value || document.getElementById('name').value || 'WebGuest'
  });
  const r = await fetch('/api/browser/join',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  const d = await r.json().catch(()=>({ok:false,error:'bad server response'}));
  const state = document.getElementById('browserState');
  if (!d.ok) { state.textContent = d.error || 'Join failed'; return; }
  browserSession = d.session;
  browserLastId = 0;
  document.getElementById('browserChatLog').dataset.empty = '1';
  document.getElementById('browserChatLog').innerHTML = '<div class="small">Connected. Polling for messages...</div>';
  state.textContent = `Joined #${d.room} as ${d.name}`;
  if (browserPollHandle) clearInterval(browserPollHandle);
  browserPollHandle = setInterval(browserPoll, 1500);
  browserPoll();
}
async function browserPoll(){
  if (!browserSession) return;
  const r = await fetch(`/api/browser/poll?session=${encodeURIComponent(browserSession)}&since=${browserLastId}`);
  const d = await r.json().catch(()=>({ok:false,error:'poll failed'}));
  if (!d.ok) { document.getElementById('browserState').textContent = d.error || 'Disconnected'; return; }
  (d.messages || []).forEach(m => { browserAddLine(m.from, m.text); browserLastId = Math.max(browserLastId, m.id || 0); });
}
async function browserSend(){
  if (!browserSession) { document.getElementById('browserState').textContent = 'Join a room first'; return; }
  const box = document.getElementById('browserMessage');
  const msg = box.value || '';
  if (!msg.trim()) return;
  const body = new URLSearchParams({ session: browserSession, message: msg });
  const r = await fetch('/api/browser/send',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  const d = await r.json().catch(()=>({ok:false,error:'send failed'}));
  if (!d.ok) { document.getElementById('browserState').textContent = d.error || 'Send failed'; return; }
  box.value = '';
  browserPoll();
}
async function browserLeave(){
  if (!browserSession) return;
  const body = new URLSearchParams({ session: browserSession });
  await fetch('/api/browser/leave',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  browserSession = '';
  browserLastId = 0;
  if (browserPollHandle) { clearInterval(browserPollHandle); browserPollHandle = null; }
  document.getElementById('browserState').textContent = 'Not joined.';
  document.getElementById('browserChatLog').dataset.empty = '1';
  document.getElementById('browserChatLog').innerHTML = '<div class="small">Join a room to start chatting.</div>';
}
document.addEventListener('keydown', (e)=>{ if(e.key==='Enter' && document.activeElement && document.activeElement.id==='browserMessage'){ browserSend(); } });

async function loadStatus(){
  const r = await fetch('/api/status'); const d = await r.json();
  document.getElementById('serverPin').textContent = d.serverPin || 'n/a';
  document.getElementById('statPeers').textContent = d.peerCount;
  document.getElementById('statRooms').textContent = d.roomCount;
  document.getElementById('statNodes').textContent = d.onlineNodes;
  document.getElementById('statMode').textContent = d.relayMode || 'relay';
  const nodes = document.getElementById('nodes');
  nodes.innerHTML = d.nodes && d.nodes.length ? d.nodes.map(n =>
    `<div class="row"><div><b>${n.displayName || n.nodeId}</b><div class="small">${n.nodeId}</div></div><div class="${n.online ? 'ok' : 'warn'}">${n.online ? 'online' : 'offline'}</div></div>`
  ).join('') : '<div class="small">No approved nodes yet.</div>';
  const rooms = document.getElementById('rooms');
  rooms.innerHTML = d.rooms && d.rooms.length ? d.rooms.map(r =>
    `<div class="row"><div><b>#${r.id}</b></div><div>${r.members} member(s)</div></div>`
  ).join('') : '<div class="small">No active rooms right now.</div>';
  document.getElementById('clientCmd').textContent =
    `securecomm_platform_single.exe client ${document.getElementById('host').value || '127.0.0.1'} 9000 ${document.getElementById('room').value || 'main'} ${document.getElementById('pass').value || 'changeme'} ${document.getElementById('name').value || 'guest'}`;
}
function copyClient(){
  const host=document.getElementById('host').value||'127.0.0.1';
  const room=document.getElementById('room').value||'main';
  const pass=document.getElementById('pass').value||'changeme';
  const name=document.getElementById('name').value||'guest';
  const text=`securecomm_platform_single.exe client ${host} 9000 ${room} ${pass} ${name}`;
  navigator.clipboard?.writeText(text);
  document.getElementById('clientCmd').textContent=text + '  (copied if browser allows)';
}
async function approveNode(){
  const body=new URLSearchParams({
    admin_token:document.getElementById('adminToken').value,
    node_id:document.getElementById('nodeId').value,
    node_token:document.getElementById('nodeTok').value,
    display_name:document.getElementById('nodeName').value
  });
  const r=await fetch('/api/admin/approve-node',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  const t=await r.text();
  document.getElementById('approveResult').textContent=t;
  loadStatus();
}
loadStatus();
setInterval(loadStatus, 5000);
</script></body></html>)HTML";
        return oss.str();
    }

    void send_http_response(SOCKET s, int code, const char* codeText, const std::string& contentType, const std::string& body) {
        std::ostringstream oss;
        oss << "HTTP/1.1 " << code << ' ' << codeText << "\r\n"
            << "Content-Type: " << contentType << "\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << body;
        const std::string resp = oss.str();
        send_all(s, resp.data(), resp.size());
    }

    std::string make_browser_session_token() {
        uint8_t bytes[16]{};
        if (!random_bytes(bytes, sizeof(bytes))) return {};
        return hex_encode(bytes, sizeof(bytes));
    }

    void append_browser_message_locked(const std::string& room, const std::string& from, const std::string& text) {
        auto& q = webRoomMessages_[room];
        BrowserChatMessage m{};
        m.id = nextBrowserMessageId_.fetch_add(1);
        m.from = from;
        m.text = text;
        m.ts = unix_time_now();
        q.push_back(std::move(m));
        while (q.size() > 200) q.pop_front();
    }

    bool browser_join_room(const std::string& room, const std::string& password, const std::string& name,
        std::string& outSessionToken, std::string& outJson) {
        if (room.empty() || room.size() > cfg::kMaxRoomLen) {
            outJson = R"({"ok":false,"error":"bad room id"})";
            return false;
        }
        if (password.empty() || password.size() > cfg::kMaxPasswordLen) {
            outJson = R"({"ok":false,"error":"bad password"})";
            return false;
        }
        if (name.empty() || name.size() > cfg::kMaxNameLen) {
            outJson = R"({"ok":false,"error":"bad display name"})";
            return false;
        }
        std::array<uint8_t, 32> verifier{};
        if (!derive_room_auth_verifier(room, password, verifier)) {
            outJson = R"({"ok":false,"error":"failed to derive room secret"})";
            return false;
        }
        if (!verify_or_create_room_password(room, verifier.data())) {
            outJson = R"({"ok":false,"error":"room password rejected"})";
            return false;
        }
        BrowserSession sess{};
        sess.token = make_browser_session_token();
        sess.room = room;
        sess.name = name;
        sess.lastSeenEpoch = unix_time_now();
        if (sess.token.empty()) {
            outJson = R"({"ok":false,"error":"failed to allocate session"})";
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(webMtx_);
            webSessions_[sess.token] = sess;
            append_browser_message_locked(room, "system", name + " joined from web");
        }
        outSessionToken = sess.token;
        outJson = std::string("{\"ok\":true,\"session\":\"") + json_escape(sess.token) +
            "\",\"room\":\"" + json_escape(room) + "\",\"name\":\"" + json_escape(name) + "\"}";
        return true;
    }

    std::string browser_poll_json(const std::string& sessionToken, uint64_t sinceId) {
        std::lock_guard<std::mutex> lock(webMtx_);
        const auto it = webSessions_.find(sessionToken);
        if (it == webSessions_.end()) return "{\"ok\":false,\"error\":\"not joined\"}";
        it->second.lastSeenEpoch = unix_time_now();
        const std::string room = it->second.room;
        const std::string name = it->second.name;
        std::ostringstream oss;
        oss << "{\"ok\":true,\"room\":\"" << json_escape(room)
            << "\",\"name\":\"" << json_escape(name)
            << "\",\"messages\":[";
        bool first = true;
        const auto mit = webRoomMessages_.find(room);
        if (mit != webRoomMessages_.end()) {
            for (const auto& m : mit->second) {
                if (m.id <= sinceId) continue;
                if (!first) oss << ',';
                first = false;
                oss << "{\"id\":" << m.id
                    << ",\"from\":\"" << json_escape(m.from)
                    << "\",\"text\":\"" << json_escape(m.text)
                    << "\",\"ts\":" << m.ts << '}';
            }
        }
        oss << "]}";
        return oss.str();
    }

    std::string browser_send_json(const std::string& sessionToken, const std::string& msg) {
        const std::string clean = trim_copy(msg);
        if (clean.empty() || clean.size() > 2048) return "{\"ok\":false,\"error\":\"bad message\"}";
        std::lock_guard<std::mutex> lock(webMtx_);
        const auto it = webSessions_.find(sessionToken);
        if (it == webSessions_.end()) return "{\"ok\":false,\"error\":\"not joined\"}";
        if (!it->second.msgRate.allow(1.0)) {
            stats_.rateLimitedEvents.fetch_add(1);
            return "{\"ok\":false,\"error\":\"rate limited\"}";
        }
        it->second.lastSeenEpoch = unix_time_now();
        append_browser_message_locked(it->second.room, it->second.name, clean);
        return "{\"ok\":true}";
    }

    void browser_leave(const std::string& sessionToken) {
        std::lock_guard<std::mutex> lock(webMtx_);
        const auto it = webSessions_.find(sessionToken);
        if (it == webSessions_.end()) return;
        append_browser_message_locked(it->second.room, "system", it->second.name + " left web chat");
        webSessions_.erase(it);
    }

    void handle_http_client(SOCKET s) {

        std::string req;
        char buf[4096];
        int n = 0;
        while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
            req.append(buf, buf + n);
            if (req.find("\r\n\r\n") != std::string::npos) break;
            if (req.size() > 1024 * 1024) break;
        }

        const size_t headerEnd = req.find("\r\n\r\n");
        const std::string head = headerEnd == std::string::npos ? req : req.substr(0, headerEnd + 4);
        std::string body = (headerEnd == std::string::npos) ? std::string() : req.substr(headerEnd + 4);

        std::istringstream iss(head);
        std::string method, path, version;
        iss >> method >> path >> version;
        std::string queryString;
        const size_t qpos = path.find('?');
        if (qpos != std::string::npos) {
            queryString = path.substr(qpos + 1);
            path = path.substr(0, qpos);
        }
        const auto query = parse_query_string(queryString);

        size_t contentLength = 0;
        std::string line;
        while (std::getline(iss, line)) {
            line = trim_copy(line);
            const std::string key = "Content-Length:";
            if (line.size() >= key.size() && _strnicmp(line.c_str(), key.c_str(), (int)key.size()) == 0) {
                contentLength = static_cast<size_t>(std::strtoull(trim_copy(line.substr(key.size())).c_str(), nullptr, 10));
            }
        }

        while (body.size() < contentLength) {
            n = recv(s, buf, sizeof(buf), 0);
            if (n <= 0) break;
            body.append(buf, buf + n);
        }

        if (method == "GET" && (path == "/" || path == "/index.html")) {
            send_http_response(s, 200, "OK", "text/html; charset=utf-8", render_home_page());
            close_socket_quiet(s);
            return;
        }

        if (method == "GET" && path == "/api/status") {
            stats_.statusRequests.fetch_add(1);
            send_http_response(s, 200, "OK", "application/json; charset=utf-8", render_status_json());
            close_socket_quiet(s);
            return;
        }

        if (method == "POST" && path == "/api/admin/approve-node") {
            const auto form = parse_form_urlencoded(body);
            if (form.find("admin_token") == form.end() || form.at("admin_token") != adminToken_) {
                send_http_response(s, 403, "Forbidden", "text/plain; charset=utf-8", "bad admin token");
                close_socket_quiet(s);
                return;
            }
            const auto getf = [&](const char* k) -> std::string {
                const auto it = form.find(k);
                return it == form.end() ? std::string() : trim_copy(it->second);
            };
            const bool ok = approve_node_from_admin(getf("node_id"), getf("node_token"), getf("display_name"));
            send_http_response(s, ok ? 200 : 400, ok ? "OK" : "Bad Request", "text/plain; charset=utf-8",
                ok ? "node approved" : "failed to approve node");
            close_socket_quiet(s);
            return;
        }


        if (method == "POST" && path == "/api/browser/join") {
            const auto form = parse_form_urlencoded(body);
            const auto getf = [&](const char* k) -> std::string {
                const auto it = form.find(k);
                return it == form.end() ? std::string() : trim_copy(it->second);
            };
            std::string sess, json;
            const bool ok = browser_join_room(getf("room"), getf("password"), getf("name"), sess, json);
            send_http_response(s, ok ? 200 : 400, ok ? "OK" : "Bad Request", "application/json; charset=utf-8", json);
            close_socket_quiet(s);
            return;
        }

        if (method == "GET" && path == "/api/browser/poll") {
            const auto it = query.find("session");
            const std::string sess = it == query.end() ? std::string() : trim_copy(it->second);
            const auto itSince = query.find("since");
            const uint64_t since = itSince == query.end() ? 0ull : static_cast<uint64_t>(std::strtoull(itSince->second.c_str(), nullptr, 10));
            send_http_response(s, 200, "OK", "application/json; charset=utf-8", browser_poll_json(sess, since));
            close_socket_quiet(s);
            return;
        }

        if (method == "POST" && path == "/api/browser/send") {
            const auto form = parse_form_urlencoded(body);
            const auto itSess = form.find("session");
            const auto itMsg = form.find("message");
            const std::string sess = itSess == form.end() ? std::string() : trim_copy(itSess->second);
            const std::string msg = itMsg == form.end() ? std::string() : itMsg->second;
            const std::string json = browser_send_json(sess, msg);
            const bool ok = json.find("\"ok\":true") != std::string::npos;
            send_http_response(s, ok ? 200 : 400, ok ? "OK" : "Bad Request", "application/json; charset=utf-8", json);
            close_socket_quiet(s);
            return;
        }

        if (method == "POST" && path == "/api/browser/leave") {
            const auto form = parse_form_urlencoded(body);
            const auto itSess = form.find("session");
            if (itSess != form.end()) browser_leave(trim_copy(itSess->second));
            send_http_response(s, 200, "OK", "application/json; charset=utf-8", "{\"ok\":true}");
            close_socket_quiet(s);
            return;
        }

        send_http_response(s, 404, "Not Found", "text/plain; charset=utf-8", "not found");
        close_socket_quiet(s);
    }

    void client_session(std::shared_ptr<PeerState> peer) {
        char ipbuf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &peer->remoteAddr.sin_addr, ipbuf, sizeof(ipbuf));
        log_line(std::string("incoming connection from ") + ipbuf + ":" + std::to_string(ntohs(peer->remoteAddr.sin_port)));

        if (!server_handshake(peer->sock, peer->chan, identity_)) {
            log_line("handshake failed");
            close_socket_quiet(peer->sock);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            peers_[peer->sock] = peer;
        }
        peer->sendThread = std::thread([this, peer] { peer_send_loop(peer); });

        bool ok = true;
        while (!stopRequested_ && ok && peer->alive.load()) {
            PacketHeader hdr{};
            std::vector<uint8_t> payload;
            ok = secure_recv_packet(peer->sock, peer->chan, hdr, payload);
            if (!ok) break;
            ok = handle_peer_packet(peer, hdr, payload);
        }

        peer->alive = false;
        cleanup_peer(peer);
        close_socket_quiet(peer->sock);
        log_line("client session ended");
    }

    bool verify_or_create_room_password(const std::string& room, const uint8_t verifier[32]) {
        std::lock_guard<std::mutex> lock(roomSecretsMtx_);
        auto it = roomSecrets_.find(room);
        if (it == roomSecrets_.end()) {
            std::array<uint8_t, 32> digest{};
            std::memcpy(digest.data(), verifier, digest.size());
            roomSecrets_[room] = digest;
            log_line("room created/auth set: " + room);
            return true;
        }
        return secure_equal_bytes(it->second.data(), verifier, it->second.size());
    }

    bool handle_node_auth_packet(const std::shared_ptr<PeerState>& peer, const std::vector<uint8_t>& payload) {
        if (payload.size() != sizeof(NodeAuth)) return false;
        NodeAuth na{};
        std::memcpy(&na, payload.data(), sizeof(na));
        const std::string nodeId = clean_fixed_cstr(na.nodeId, sizeof(na.nodeId));
        const std::string token = clean_fixed_cstr(na.token, sizeof(na.token));
        const std::string displayName = clean_fixed_cstr(na.displayName, sizeof(na.displayName));
        if (nodeId.empty() || token.empty()) return false;

        char ipbuf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &peer->remoteAddr.sin_addr, ipbuf, sizeof(ipbuf));

        {
            std::lock_guard<std::mutex> lock(nodesMtx_);
            auto it = approvedNodes_.find(nodeId);
            if (it == approvedNodes_.end() || it->second.token != token) {
                stats_.authFailures.fetch_add(1);
                send_system_notice(peer, "node auth rejected");
                return true;
            }
            it->second.online = true;
            it->second.lastSeenEpoch = unix_time_now();
            it->second.lastIp = ipbuf;
            if (!displayName.empty()) it->second.displayName = displayName;
            peer->role = ROLE_EDGE;
            peer->nodeId = nodeId;
            peer->nodeDisplayName = it->second.displayName.empty() ? nodeId : it->second.displayName;
            peer->authenticated = true;
        }

        send_system_notice(peer, "node authenticated: " + nodeId);
        log_line("edge node authenticated: " + nodeId + " from " + std::string(ipbuf));
        return true;
    }


    bool handle_proxy_auth_packet(const std::shared_ptr<PeerState>& peer, const std::vector<uint8_t>& payload) {
        if (payload.size() != sizeof(ProxyAuth)) return false;
        ProxyAuth pa{};
        std::memcpy(&pa, payload.data(), sizeof(pa));
        const std::string nodeId = clean_fixed_cstr(pa.nodeId, sizeof(pa.nodeId));
        const std::string token = clean_fixed_cstr(pa.token, sizeof(pa.token));
        const std::string displayName = clean_fixed_cstr(pa.displayName, sizeof(pa.displayName));
        if (nodeId.empty() || token.empty()) return false;

        char ipbuf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &peer->remoteAddr.sin_addr, ipbuf, sizeof(ipbuf));

        {
            std::lock_guard<std::mutex> lock(nodesMtx_);
            auto it = approvedNodes_.find(nodeId);
            if (it == approvedNodes_.end() || it->second.token != token) {
                stats_.authFailures.fetch_add(1);
                send_system_notice(peer, "proxy node auth rejected");
                return false;
            }
            it->second.online = true;
            it->second.lastSeenEpoch = unix_time_now();
            it->second.lastIp = ipbuf;
            if (!displayName.empty()) it->second.displayName = displayName;
            peer->proxiedByNodeId = nodeId;
        }

        log_line("proxied client connection accepted via node " + nodeId + " from " + std::string(ipbuf));
        return true;
    }

    bool handle_auth_packet(const std::shared_ptr<PeerState>& peer, const std::vector<uint8_t>& payload) {
        if (payload.size() != sizeof(RoomAuth)) return false;
        RoomAuth ra{};
        std::memcpy(&ra, payload.data(), sizeof(ra));

        std::string room = clean_fixed_cstr(ra.room, sizeof(ra.room));
        std::string name = clean_fixed_cstr(ra.name, sizeof(ra.name));

        if (room.empty() || room.size() > cfg::kMaxRoomLen) return false;
        if (name.empty()) name = make_guest_name();
        if (name.size() > cfg::kMaxNameLen) return false;

        if (!verify_or_create_room_password(room, ra.verifier)) {
            stats_.authFailures.fetch_add(1);
            send_system_notice(peer, "room password rejected");
            return true;
        }

        const bool firstAuth = !peer->authenticated.load();
        peer->authenticated = true;
        peer->role = ROLE_CLIENT;
        peer->name = name;
        join_room(peer, room);
        if (firstAuth) {
            std::string welcome = "welcome " + peer->name;
            if (!peer->proxiedByNodeId.empty()) welcome += " (via node " + peer->proxiedByNodeId + ")";
            send_system_notice(peer, welcome);
        }
        return true;
    }

    bool handle_peer_packet(const std::shared_ptr<PeerState>& peer, const PacketHeader& hdr, const std::vector<uint8_t>& payload) {
        if (!peer->authenticated.load() &&
            hdr.type != PKT_AUTH &&
            hdr.type != PKT_NODE_AUTH &&
            hdr.type != PKT_PROXY_AUTH &&
            hdr.type != PKT_PING &&
            hdr.type != PKT_PONG) {
            send_system_notice(peer, "authenticate with room id and password first");
            return false;
        }

        switch (hdr.type) {
        case PKT_AUTH: {
            return handle_auth_packet(peer, payload);
        }
        case PKT_NODE_AUTH: {
            return handle_node_auth_packet(peer, payload);
        }
        case PKT_PROXY_AUTH: {
            return handle_proxy_auth_packet(peer, payload);
        }
        case PKT_REGISTER:
        case PKT_JOIN: {
            send_system_notice(peer, "legacy register/join disabled; use room id + password auth");
            return true;
        }
        case PKT_MESSAGE: {
            if (peer->role != ROLE_CLIENT) return false;
            send_system_notice(peer, "plaintext room messages are disabled; use room E2EE");
            return false;
        }
        case PKT_PING: {
            return enqueue_peer_packet(peer, PKT_PONG, nullptr, 0);
        }
        case PKT_PONG: {
            return true;
        }
        case PKT_FILE_BEGIN:
        case PKT_FILE_CHUNK:
        case PKT_FILE_END: {
            if (peer->role != ROLE_CLIENT) return false;
            send_system_notice(peer, "plaintext room file transfer is disabled; use room E2EE");
            return false;
        }
        case PKT_ROOM_E2EE: {
            if (peer->role != ROLE_CLIENT) return false;
            if (peer->room.empty()) {
                send_system_notice(peer, "join a room first");
                return true;
            }
            if (payload.size() < sizeof(RoomSealedHeader)) return false;
            RoomSealedHeader sh{};
            std::memcpy(&sh, payload.data(), sizeof(sh));
            if (sh.cipherSize > cfg::kMaxCipherPayload) return false;
            if (sh.plainSize > cfg::kMaxPlainPayload) return false;
            if (sh.flags != 0) return false;
            if (sh.kind < ROOMMSG_TEXT || sh.kind > ROOMMSG_FILE_END) return false;
            if (payload.size() != sizeof(RoomSealedHeader) + sh.cipherSize) return false;
            if (sh.kind == ROOMMSG_TEXT) {
                if (!allow_message_rate(peer, payload.size())) return true;
                stats_.messagesReceived.fetch_add(1);
                stats_.messageBytesReceived.fetch_add(static_cast<uint64_t>(payload.size()));
                stats_.observe_largest(stats_.largestMessageBytes, static_cast<uint64_t>(sh.plainSize));
            }
            else if (sh.kind == ROOMMSG_FILE_BEGIN) {
                stats_.filesStarted.fetch_add(1);
            }
            else if (sh.kind == ROOMMSG_FILE_CHUNK) {
                if (!allow_file_rate(peer, peer->room, payload.size())) return true;
                stats_.fileChunksRelayed.fetch_add(1);
                stats_.fileBytesRelayed.fetch_add(static_cast<uint64_t>(sh.plainSize));
            }
            else if (sh.kind == ROOMMSG_FILE_END) {
                stats_.filesCompleted.fetch_add(1);
            }
            broadcast_room(peer->room, hdr.type, payload.data(), static_cast<uint32_t>(payload.size()), peer->sock);
            return true;
        }
        default:
            return true;
        }
    }

    void send_system_notice(const std::shared_ptr<PeerState>& peer, const std::string& msg) {
        enqueue_peer_packet(peer, PKT_SYSTEM_NOTICE, msg.data(), static_cast<uint32_t>(msg.size()));
    }

    void join_room(const std::shared_ptr<PeerState>& peer, const std::string& room) {
        std::string oldRoom;
        bool oldRoomDeleted = false;
        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            oldRoom = peer->room;
            if (!peer->room.empty()) {
                auto rit = rooms_.find(peer->room);
                if (rit != rooms_.end()) {
                    rit->second.erase(peer->sock);
                    if (rit->second.empty()) {
                        rooms_.erase(rit);
                        roomRates_.erase(peer->room);
                        oldRoomDeleted = true;
                    }
                }
            }
            peer->room = room;
            rooms_[room].insert(peer->sock);
            if (!roomRates_.count(room)) roomRates_[room].fileBytes.configure(static_cast<double>(cfg::kRoomFileBytesPerSec), static_cast<double>(cfg::kRoomFileBurstBytes));
        }

        if (oldRoomDeleted) {
            std::lock_guard<std::mutex> lock(roomSecretsMtx_);
            roomSecrets_.erase(oldRoom);
        }

        log_line((peer->name.empty() ? std::string("peer") : peer->name) + " joined room " + room);
        send_system_notice(peer, "joined room " + room);
        if (!oldRoom.empty() && oldRoom != room) notify_room_peer_list(oldRoom);
        notify_room_peer_list(room);
    }

    void build_room_snapshot(const std::string& room, SOCKET excludeSock,
        std::vector<std::shared_ptr<PeerState>>& targets,
        std::vector<std::string>* names = nullptr) {
        std::lock_guard<std::mutex> lock(peersMtx_);
        const auto it = rooms_.find(room);
        if (it == rooms_.end()) return;
        for (SOCKET s : it->second) {
            auto pit = peers_.find(s);
            if (pit == peers_.end()) continue;
            if (names) names->push_back(pit->second->name.empty() ? std::string("(unnamed)") : pit->second->name);
            if (s != excludeSock) targets.push_back(pit->second);
        }
    }

    void broadcast_room(const std::string& room, uint32_t type, const void* data, uint32_t size, SOCKET excludeSock) {
        std::vector<std::shared_ptr<PeerState>> targets;
        build_room_snapshot(room, excludeSock, targets, nullptr);

        for (auto& p : targets) {
            if (enqueue_peer_packet(p, type, data, size)) {
                if (type == PKT_MESSAGE) {
                    stats_.messagesRelayed.fetch_add(1);
                    stats_.messageBytesRelayed.fetch_add(size);
                }
                else if (type == PKT_FILE_CHUNK) {
                    stats_.fileBytesRelayed.fetch_add(size);
                }
                else if (type == PKT_ROOM_E2EE && size >= sizeof(RoomSealedHeader)) {
                    const RoomSealedHeader* sh = static_cast<const RoomSealedHeader*>(data);
                    if (sh->kind == ROOMMSG_TEXT) {
                        stats_.messagesRelayed.fetch_add(1);
                        stats_.messageBytesRelayed.fetch_add(sh->plainSize);
                    }
                    else if (sh->kind == ROOMMSG_FILE_CHUNK) {
                        stats_.fileBytesRelayed.fetch_add(sh->plainSize);
                    }
                }
            }
        }
    }

    void notify_room_peer_list(const std::string& room) {
        std::vector<std::shared_ptr<PeerState>> targets;
        std::vector<std::string> names;
        build_room_snapshot(room, INVALID_SOCKET, targets, &names);
        if (targets.empty()) return;

        std::sort(names.begin(), names.end());
        std::ostringstream oss;
        for (size_t i = 0; i < names.size(); ++i) {
            if (i) oss << '\n';
            oss << names[i];
        }
        const std::string payload = oss.str();

        for (auto& p : targets) {
            if (!enqueue_peer_packet(p, PKT_PEER_LIST, payload.data(), static_cast<uint32_t>(payload.size()))) {
                log_warn("failed to queue peer list to " + (p->name.empty() ? std::string("(unnamed)") : p->name));
            }
        }
    }

    void cleanup_peer(const std::shared_ptr<PeerState>& peer) {
        if (peer->role == ROLE_EDGE && !peer->nodeId.empty()) {
            std::lock_guard<std::mutex> lock(nodesMtx_);
            auto it = approvedNodes_.find(peer->nodeId);
            if (it != approvedNodes_.end()) {
                it->second.online = false;
                it->second.lastSeenEpoch = unix_time_now();
            }
        }
        std::string oldRoom;
        bool oldRoomDeleted = false;
        {
            std::lock_guard<std::mutex> lock(peersMtx_);
            oldRoom = peer->room;
            if (!peer->room.empty()) {
                auto rit = rooms_.find(peer->room);
                if (rit != rooms_.end()) {
                    rit->second.erase(peer->sock);
                    if (rit->second.empty()) {
                        rooms_.erase(rit);
                        roomRates_.erase(peer->room);
                        oldRoomDeleted = true;
                    }
                }
            }
            peers_.erase(peer->sock);
        }
        if (oldRoomDeleted) {
            std::lock_guard<std::mutex> lock(roomSecretsMtx_);
            roomSecrets_.erase(oldRoom);
        }
        peer->sendStop = true;
        peer->queueCv.notify_all();
        shutdown(peer->sock, SD_BOTH);
        if (peer->sendThread.joinable()) peer->sendThread.join();
        if (!oldRoom.empty()) notify_room_peer_list(oldRoom);
    }

private:
    uint16_t hubPort_ = static_cast<uint16_t>(cfg::kDefaultHubPort);
    uint16_t httpPort_ = static_cast<uint16_t>(cfg::kDefaultHttpPort);

    SOCKET listenSock_ = INVALID_SOCKET;
    SOCKET httpSock_ = INVALID_SOCKET;
    std::atomic<bool> stopRequested_{ false };

    std::mutex peersMtx_;
    std::unordered_map<SOCKET, std::shared_ptr<PeerState>> peers_;
    std::unordered_map<std::string, std::set<SOCKET>> rooms_;
    std::mutex webMtx_;
    std::unordered_map<std::string, BrowserSession> webSessions_;
    std::unordered_map<std::string, std::deque<BrowserChatMessage>> webRoomMessages_;
    std::atomic<uint64_t> nextBrowserMessageId_{ 1 };
    std::unordered_map<std::string, RoomRateState> roomRates_;
    RuntimeStats stats_;

    std::mutex roomSecretsMtx_;
    std::unordered_map<std::string, std::array<uint8_t, 32>> roomSecrets_;

    std::mutex nodesMtx_;
    std::unordered_map<std::string, NodeRecord> approvedNodes_;
    std::string adminToken_;
    std::string serverPinHex_;

    EcdsaP256Identity identity_;

    std::thread acceptThread_;
    std::thread httpThread_;
    std::thread heartbeatThread_;

    std::mutex sessionThreadsMtx_;
    std::vector<std::thread> sessionThreads_;

    std::mutex httpClientThreadsMtx_;
    std::vector<std::thread> httpClientThreads_;
};

class ClientApp {
public:
    ClientApp(std::string host, uint16_t port, std::string room, std::string password, std::string name, std::string expectedPin)
        : host_(std::move(host)), port_(port), room_(std::move(room)), roomPassword_(std::move(password)), name_(std::move(name)), expectedPinHex_(std::move(expectedPin)) {
        localMsgRate_.configure(static_cast<double>(cfg::kMsgRatePerSec), static_cast<double>(cfg::kMsgBurst));
        localFileRate_.configure(static_cast<double>(cfg::kClientFileBytesPerSec), static_cast<double>(cfg::kClientFileBurstBytes));
    }

    ~ClientApp() { stop(); }

    bool start() {
        if (name_.empty()) name_ = make_guest_name();
        if (!update_room_material(room_, roomPassword_)) return false;
        if (room_.empty() || room_.size() > cfg::kMaxRoomLen) return false;
        if (roomPassword_.empty() || roomPassword_.size() > cfg::kMaxPasswordLen) return false;
        if (name_.size() > cfg::kMaxNameLen) return false;

        stopRequested_ = false;
        stdinThread_ = std::thread([this] { stdin_loop(); });
        connectThread_ = std::thread([this] { connect_manager_loop(); });
        log_line("client started for " + host_ + ":" + std::to_string(port_) + " as " + name_ + " in room " + room_);
        return true;
    }

    void wait() {
        if (stdinThread_.joinable()) stdinThread_.join();
        if (connectThread_.joinable()) connectThread_.join();
    }

    void stop() {
        if (stopRequested_.exchange(true)) return;
        {
            std::lock_guard<std::mutex> lock(connMtx_);
            if (conn_) {
                conn_->alive = false;
                close_socket_quiet(conn_->sock);
            }
        }
        if (stdinThread_.joinable()) stdinThread_.join();
        if (connectThread_.joinable()) connectThread_.join();
        cleanup_transfer_map(incomingTransfers_);
    }

private:
    struct Connection {
        SOCKET sock = INVALID_SOCKET;
        SecureChannel chan;
        std::mutex sendMtx;
        std::atomic<bool> alive{ false };
        std::string serverPinHex;
    };

    bool update_room_material(const std::string& room, const std::string& password) {
        if (room.empty() || room.size() > cfg::kMaxRoomLen) return false;
        if (password.empty() || password.size() > cfg::kMaxPasswordLen) return false;
        std::array<uint8_t, 32> verifier{};
        std::array<uint8_t, 32> key{};
        if (!derive_room_auth_verifier(room, password, verifier)) return false;
        if (!derive_room_e2ee_key(room, password, key)) return false;
        std::lock_guard<std::mutex> lock(roomStateMtx_);
        room_ = room;
        roomPassword_ = password;
        roomVerifier_ = verifier;
        roomE2eeKey_ = key;
        return true;
    }

    void snapshot_room_material(std::string& room, std::array<uint8_t, 32>& verifier, std::array<uint8_t, 32>& key) {
        std::lock_guard<std::mutex> lock(roomStateMtx_);
        room = room_;
        verifier = roomVerifier_;
        key = roomE2eeKey_;
    }

    std::shared_ptr<Connection> current_connection() {
        std::lock_guard<std::mutex> lock(connMtx_);
        return conn_;
    }

    bool encrypt_room_payload(uint32_t kind, const void* plainData, uint32_t plainSize, std::vector<uint8_t>& out) {
        if (plainSize > cfg::kMaxPlainPayload) return false;
        std::array<uint8_t, 32> key{};
        std::string roomCopy;
        std::array<uint8_t, 32> verifier{};
        snapshot_room_material(roomCopy, verifier, key);
        AesGcmSession aes;
        if (!aes.init_from_raw_key(key.data())) return false;
        RoomSealedHeader sh{};
        sh.kind = kind;
        sh.flags = 0;
        sh.plainSize = plainSize;
        if (!random_bytes(sh.nonce, sizeof(sh.nonce))) return false;
        std::array<uint8_t, 20> aad{};
        build_room_sealed_aad(sh.kind, sh.flags, sh.plainSize, aad);
        std::vector<uint8_t> cipher;
        if (!aes.encrypt(reinterpret_cast<const uint8_t*>(plainData), plainSize, sh.nonce, cipher, sh.tag, aad.data(), aad.size())) return false;
        sh.cipherSize = static_cast<uint32_t>(cipher.size());
        out.resize(sizeof(RoomSealedHeader) + cipher.size());
        std::memcpy(out.data(), &sh, sizeof(sh));
        if (!cipher.empty()) std::memcpy(out.data() + sizeof(sh), cipher.data(), cipher.size());
        return true;
    }

    bool decrypt_room_payload(const std::vector<uint8_t>& payload, uint32_t& kindOut, std::vector<uint8_t>& plainOut) {
        if (payload.size() < sizeof(RoomSealedHeader)) return false;
        RoomSealedHeader sh{};
        std::memcpy(&sh, payload.data(), sizeof(sh));
        if (sh.cipherSize > cfg::kMaxCipherPayload) return false;
        if (sh.plainSize > cfg::kMaxPlainPayload) return false;
        if (sh.flags != 0) return false;
        if (sh.kind < ROOMMSG_TEXT || sh.kind > ROOMMSG_FILE_END) return false;
        if (payload.size() != sizeof(RoomSealedHeader) + sh.cipherSize) return false;
        std::array<uint8_t, 32> key{};
        std::string roomCopy;
        std::array<uint8_t, 32> verifier{};
        snapshot_room_material(roomCopy, verifier, key);
        AesGcmSession aes;
        if (!aes.init_from_raw_key(key.data())) return false;
        const uint8_t* cipher = payload.data() + sizeof(RoomSealedHeader);
        std::array<uint8_t, 20> aad{};
        build_room_sealed_aad(sh.kind, sh.flags, sh.plainSize, aad);
        if (!aes.decrypt(cipher, sh.cipherSize, sh.nonce, sh.tag, plainOut, aad.data(), aad.size())) return false;
        if (plainOut.size() != sh.plainSize) return false;
        kindOut = sh.kind;
        return true;
    }

    bool send_auth_on(const std::shared_ptr<Connection>& c) {
        RoomAuth ra{};
        std::string roomCopy;
        std::array<uint8_t, 32> verifier{};
        std::array<uint8_t, 32> key{};
        snapshot_room_material(roomCopy, verifier, key);
        copy_trunc_cstr(ra.room, roomCopy);
        std::memcpy(ra.verifier, verifier.data(), verifier.size());
        copy_trunc_cstr(ra.name, name_);
        std::lock_guard<std::mutex> lock(c->sendMtx);
        return secure_send_packet(c->sock, c->chan, PKT_AUTH, &ra, sizeof(ra));
    }

    bool connect_once() {
        std::string resolvedHost;
        SOCKET sock = connect_to_host(host_, port_, &resolvedHost);
        if (sock == INVALID_SOCKET) return false;

        auto c = std::make_shared<Connection>();
        c->sock = sock;
        if (!client_handshake(c->sock, c->chan, host_, port_, expectedPinHex_, c->serverPinHex)) {
            close_socket_quiet(c->sock);
            return false;
        }
        // Re-authenticate after every successful handshake, including reconnects.
        if (!send_auth_on(c)) {
            close_socket_quiet(c->sock);
            return false;
        }
        c->alive = true;
        {
            std::lock_guard<std::mutex> lock(connMtx_);
            conn_ = c;
            lastServerPinHex_ = c->serverPinHex;
        }
        log_line("connected to " + host_ + ":" + std::to_string(port_) + " as " + name_ + " (server pin " + c->serverPinHex + ")");
        recv_loop(c);
        {
            std::lock_guard<std::mutex> lock(connMtx_);
            if (conn_ == c) conn_.reset();
        }
        return !stopRequested_.load();
    }

    void connect_manager_loop() {
        uint32_t backoffMs = cfg::kReconnectInitialBackoffMs;
        while (!stopRequested_) {
            const auto before = std::chrono::steady_clock::now();
            const bool keepGoing = connect_once();
            if (stopRequested_) break;
            connected_ = false;
            const auto aliveMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before).count();
            if (aliveMs > 10000) backoffMs = cfg::kReconnectInitialBackoffMs;
            if (!keepGoing) {
                log_warn("connection attempt failed; retrying in " + std::to_string(backoffMs) + " ms");
            }
            else {
                log_warn("connection dropped; reconnecting in " + std::to_string(backoffMs) + " ms");
            }
            uint32_t waited = 0;
            while (!stopRequested_ && waited < backoffMs) {
                const uint32_t step = std::min<uint32_t>(250, backoffMs - waited);
                std::this_thread::sleep_for(std::chrono::milliseconds(step));
                waited += step;
            }
            backoffMs = std::min<uint32_t>(backoffMs * 2, cfg::kReconnectMaxBackoffMs);
        }
    }

    bool allow_local_message_send(size_t bytes) {
        std::lock_guard<std::mutex> lock(localRateMtx_);
        return bytes <= cfg::kMaxTextLen && localMsgRate_.allow(1.0);
    }

    bool allow_local_file_send(size_t bytes) {
        std::lock_guard<std::mutex> lock(localRateMtx_);
        return localFileRate_.allow(static_cast<double>(bytes));
    }

    bool send_text_message(const std::string& line) {
        if (!allow_local_message_send(line.size())) {
            std::cout << "local message rate limit exceeded" << std::endl;
            return false;
        }
        auto c = current_connection();
        if (!c || !c->alive.load()) {
            std::cout << "not connected; reconnecting..." << std::endl;
            return false;
        }
        std::vector<uint8_t> sealed;
        const std::string text = name_ + ": " + line;
        if (!encrypt_room_payload(ROOMMSG_TEXT, text.data(), static_cast<uint32_t>(text.size()), sealed)) return false;
        std::lock_guard<std::mutex> lock(c->sendMtx);
        return secure_send_packet(c->sock, c->chan, PKT_ROOM_E2EE, sealed.data(), static_cast<uint32_t>(sealed.size()));
    }

    void recv_loop(const std::shared_ptr<Connection>& c) {
        connected_ = true;
        while (!stopRequested_ && c->alive.load()) {
            PacketHeader hdr{};
            std::vector<uint8_t> payload;
            if (!secure_recv_packet(c->sock, c->chan, hdr, payload)) break;
            handle_server_packet(hdr, payload);
        }
        connected_ = false;
        c->alive = false;
        close_socket_quiet(c->sock);
        cleanup_transfer_map(incomingTransfers_);
    }

    void handle_room_e2ee_packet(const std::vector<uint8_t>& payload) {
        uint32_t kind = 0;
        std::vector<uint8_t> plain;
        if (!decrypt_room_payload(payload, kind, plain)) {
            log_warn("failed to decrypt room payload");
            return;
        }
        switch (kind) {
        case ROOMMSG_TEXT: {
            std::string s(reinterpret_cast<const char*>(plain.data()), plain.size());
            std::cout << s << std::endl;
            break;
        }
        case ROOMMSG_FILE_BEGIN: {
            if (plain.size() < sizeof(FileBegin)) break;
            FileBegin fb{};
            std::memcpy(&fb, plain.data(), sizeof(fb));
            begin_incoming_file(fb);
            break;
        }
        case ROOMMSG_FILE_CHUNK: {
            if (plain.size() < sizeof(FileChunk)) break;
            FileChunk fc{};
            std::memcpy(&fc, plain.data(), sizeof(fc));
            if (plain.size() < sizeof(FileChunk) + fc.size) break;
            const uint8_t* bytes = plain.data() + sizeof(FileChunk);
            write_incoming_file_chunk(fc, bytes);
            break;
        }
        case ROOMMSG_FILE_END: {
            if (plain.size() < sizeof(FileEnd)) break;
            FileEnd fe{};
            std::memcpy(&fe, plain.data(), sizeof(fe));
            end_incoming_file(fe);
            break;
        }
        default:
            break;
        }
    }

    void handle_server_packet(const PacketHeader& hdr, const std::vector<uint8_t>& payload) {
        switch (hdr.type) {
        case PKT_SYSTEM_NOTICE: {
            std::string s(reinterpret_cast<const char*>(payload.data()), payload.size());
            std::cout << s << std::endl;
            break;
        }
        case PKT_MESSAGE:
        case PKT_FILE_BEGIN:
        case PKT_FILE_CHUNK:
        case PKT_FILE_END: {
            log_warn("received deprecated plaintext room traffic; dropping");
            break;
        }
        case PKT_PEER_LIST: {
            std::string s(reinterpret_cast<const char*>(payload.data()), payload.size());
            std::replace(s.begin(), s.end(), '\n', ',');
            std::cout << "peers: " << s << std::endl;
            break;
        }
        case PKT_PING: {
            auto c = current_connection();
            if (!c || !c->alive.load()) break;
            std::lock_guard<std::mutex> lock(c->sendMtx);
            secure_send_packet(c->sock, c->chan, PKT_PONG, nullptr, 0);
            break;
        }
        case PKT_ROOM_E2EE: {
            handle_room_e2ee_packet(payload);
            break;
        }
        default:
            break;
        }
    }

    void stdin_loop() {
        for (;;) {
            if (stopRequested_) break;

            std::string line;
            if (!std::getline(std::cin, line)) {
                stopRequested_ = true;
                auto c = current_connection();
                if (c) close_socket_quiet(c->sock);
                break;
            }
            if (line.empty()) continue;

            if (line == "/quit") {
                stopRequested_ = true;
                auto c = current_connection();
                if (c) close_socket_quiet(c->sock);
                break;
            }

            if (line == "/pin") {
                std::string pin;
                {
                    std::lock_guard<std::mutex> lock(connMtx_);
                    pin = lastServerPinHex_;
                }
                if (pin.empty()) pin = "(not connected yet)";
                std::cout << "server pin: " << pin << std::endl;
                continue;
            }

            if (line.rfind("/sendfile ", 0) == 0) {
                const std::string path = trim_copy(line.substr(10));
                send_file(path);
                continue;
            }

            if (line.rfind("/join ", 0) == 0) {
                const std::string rest = trim_copy(line.substr(6));
                const size_t sp = rest.find(' ');
                if (sp == std::string::npos) {
                    std::cout << "usage: /join <room> <password>" << std::endl;
                    continue;
                }
                const std::string room = trim_copy(rest.substr(0, sp));
                const std::string password = trim_copy(rest.substr(sp + 1));
                if (!update_room_material(room, password)) {
                    std::cout << "invalid room/password" << std::endl;
                    continue;
                }
                auto c = current_connection();
                if (c && c->alive.load()) {
                    if (!send_auth_on(c)) {
                        std::cout << "failed to send room auth" << std::endl;
                    }
                }
                else {
                    std::cout << "room updated; it will authenticate after reconnect" << std::endl;
                }
                continue;
            }

            if (!send_text_message(line)) {
                std::cout << "message not sent" << std::endl;
            }
        }
    }

    bool begin_incoming_file(const FileBegin& fb) {
        if (incomingTransfers_.count(fb.transferId)) return false;
        const std::string originalName = sanitize_filename(file_name_only(fb.filename));
        const std::string outName = make_unique_recv_name(originalName);
        std::FILE* fp = nullptr;
        errno_t er = fopen_s(&fp, outName.c_str(), "wb");
        if (er != 0 || !fp) {
            std::cout << "failed to create incoming file: " << outName << std::endl;
            return false;
        }

        std::string roomCopy;
        std::array<uint8_t, 32> verifier{};
        std::array<uint8_t, 32> roomKey{};
        snapshot_room_material(roomCopy, verifier, roomKey);

        TransferSink sink{};
        sink.fp = fp;
        sink.total = fb.fileSize;
        sink.nextOffset = 0;
        sink.name = outName;
        sink.originalName = originalName;
        if (!derive_file_mac_key(roomKey.data(), fb.transferId, fb.fileSize, sink.originalName, sink.macKey.data())) {
            std::fclose(fp);
            DeleteFileA(outName.c_str());
            return false;
        }
        incomingTransfers_[fb.transferId] = std::move(sink);

        std::cout << "receiving file -> " << outName << " (" << fb.fileSize << " bytes)" << std::endl;
        return true;
    }

    bool write_incoming_file_chunk(const FileChunk& fc, const uint8_t* bytes) {
        auto it = incomingTransfers_.find(fc.transferId);
        if (it == incomingTransfers_.end()) return false;
        TransferSink& sink = it->second;
        if (!sink.fp) return false;
        if (fc.offset != sink.nextOffset) return false;
        if (fc.size > sink.total || fc.offset > sink.total || (fc.offset + fc.size) > sink.total) return false;
        if (_fseeki64(sink.fp, static_cast<__int64>(fc.offset), SEEK_SET) != 0) return false;
        const size_t written = std::fwrite(bytes, 1, fc.size, sink.fp);
        if (written != fc.size) return false;
        sink.nextOffset += written;
        return true;
    }

    bool end_incoming_file(const FileEnd& fe) {
        auto it = incomingTransfers_.find(fe.transferId);
        if (it == incomingTransfers_.end()) return false;
        TransferSink& sink = it->second;
        if (sink.fp) {
            std::fflush(sink.fp);
            std::fclose(sink.fp);
            sink.fp = nullptr;
        }
        if (fe.fileSize != sink.total || sink.nextOffset != sink.total) {
            DeleteFileA(sink.name.c_str());
            incomingTransfers_.erase(it);
            std::cout << "file receive failed integrity/size check" << std::endl;
            return false;
        }
        uint8_t actualMac[32]{};
        const bool macOk = compute_file_mac_from_path(sink.name, sink.macKey.data(), fe.transferId, sink.total, sink.originalName, actualMac)
            && secure_equal_bytes(actualMac, fe.mac, sizeof(actualMac));
        SecureZeroMemory(actualMac, sizeof(actualMac));
        if (!macOk) {
            DeleteFileA(sink.name.c_str());
            incomingTransfers_.erase(it);
            std::cout << "file receive failed MAC verification and was deleted" << std::endl;
            return false;
        }
        std::cout << "file received -> " << sink.name << " (" << sink.nextOffset << " bytes, verified)" << std::endl;
        incomingTransfers_.erase(it);
        return true;
    }

    void send_file(const std::string& path) {
        auto c = current_connection();
        if (!c || !c->alive.load()) {
            std::cout << "not connected; reconnecting..." << std::endl;
            return;
        }

        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) {
            std::cout << "failed to open: " << path << std::endl;
            return;
        }

        ifs.seekg(0, std::ios::end);
        const uint64_t fileSize = static_cast<uint64_t>(ifs.tellg());
        ifs.seekg(0, std::ios::beg);

        uint64_t transferId = 0;
        if (!random_bytes(reinterpret_cast<uint8_t*>(&transferId), sizeof(transferId))) {
            std::cout << "failed to allocate transfer id" << std::endl;
            return;
        }

        FileBegin fb{};
        fb.transferId = transferId;
        fb.fileSize = fileSize;
        const std::string base = sanitize_filename(file_name_only(path));
        copy_trunc_cstr(fb.filename, base);

        std::vector<uint8_t> sealed;
        if (!encrypt_room_payload(ROOMMSG_FILE_BEGIN, &fb, sizeof(fb), sealed)) {
            std::cout << "failed to protect file begin" << std::endl;
            return;
        }

        {
            std::lock_guard<std::mutex> lock(c->sendMtx);
            if (!secure_send_packet(c->sock, c->chan, PKT_ROOM_E2EE, sealed.data(), static_cast<uint32_t>(sealed.size()))) {
                std::cout << "failed to send file begin" << std::endl;
                return;
            }
        }

        std::vector<uint8_t> chunkBuf(cfg::kChunkSize);
        uint64_t offset = 0;
        while (ifs && offset < fileSize && !stopRequested_) {
            ifs.read(reinterpret_cast<char*>(chunkBuf.data()), chunkBuf.size());
            const uint32_t got = static_cast<uint32_t>(ifs.gcount());
            if (got == 0) break;

            std::vector<uint8_t> packet(sizeof(FileChunk) + got);
            FileChunk fc{};
            fc.transferId = transferId;
            fc.offset = offset;
            fc.size = got;
            std::memcpy(packet.data(), &fc, sizeof(fc));
            std::memcpy(packet.data() + sizeof(fc), chunkBuf.data(), got);

            sealed.clear();
            if (!encrypt_room_payload(ROOMMSG_FILE_CHUNK, packet.data(), static_cast<uint32_t>(packet.size()), sealed)) {
                std::cout << "failed to protect file chunk" << std::endl;
                return;
            }

            if (!allow_local_file_send(got)) {
                std::cout << "local file rate limit exceeded" << std::endl;
                return;
            }
            {
                std::lock_guard<std::mutex> lock(c->sendMtx);
                if (!secure_send_packet(c->sock, c->chan, PKT_ROOM_E2EE, sealed.data(), static_cast<uint32_t>(sealed.size()))) {
                    std::cout << "failed during file send" << std::endl;
                    return;
                }
            }

            offset += got;
        }

        ifs.close();
        if (offset != fileSize) {
            std::cout << "failed to read full file during send" << std::endl;
            return;
        }

        FileEnd fe{};
        fe.transferId = transferId;
        fe.fileSize = fileSize;
        std::array<uint8_t, 32> roomKey{};
        std::string roomCopy;
        std::array<uint8_t, 32> verifier{};
        snapshot_room_material(roomCopy, verifier, roomKey);
        uint8_t fileMacKey[32]{};
        if (!derive_file_mac_key(roomKey.data(), transferId, fileSize, base, fileMacKey)) {
            std::cout << "failed to derive file MAC key" << std::endl;
            return;
        }
        if (!compute_file_mac_from_path(path, fileMacKey, transferId, fileSize, base, fe.mac)) {
            SecureZeroMemory(fileMacKey, sizeof(fileMacKey));
            std::cout << "failed to compute file MAC" << std::endl;
            return;
        }
        SecureZeroMemory(fileMacKey, sizeof(fileMacKey));
        sealed.clear();
        if (!encrypt_room_payload(ROOMMSG_FILE_END, &fe, sizeof(fe), sealed)) {
            std::cout << "failed to protect file end" << std::endl;
            return;
        }
        {
            std::lock_guard<std::mutex> lock(c->sendMtx);
            if (!secure_send_packet(c->sock, c->chan, PKT_ROOM_E2EE, sealed.data(), static_cast<uint32_t>(sealed.size()))) {
                std::cout << "failed to send file end" << std::endl;
                return;
            }
        }

        std::cout << "file sent: " << base << " (" << fileSize << " bytes, room E2EE + MAC)" << std::endl;
    }

private:
    std::string host_;
    uint16_t port_{};
    std::string room_;
    std::string roomPassword_;
    std::string name_;
    std::string expectedPinHex_;

    std::mutex roomStateMtx_;
    std::array<uint8_t, 32> roomVerifier_{};
    std::array<uint8_t, 32> roomE2eeKey_{};

    std::mutex connMtx_;
    std::shared_ptr<Connection> conn_;
    std::string lastServerPinHex_;

    std::atomic<bool> stopRequested_{ false };
    std::atomic<bool> connected_{ false };
    std::thread connectThread_;
    std::thread stdinThread_;
    std::mutex localRateMtx_;
    TokenBucket localMsgRate_;
    TokenBucket localFileRate_;
    std::unordered_map<uint64_t, TransferSink> incomingTransfers_;
};

class EdgeNodeApp {
public:
    EdgeNodeApp(std::string host, uint16_t port, std::string nodeId, std::string nodeToken, std::string displayName, std::string expectedPin)
        : host_(std::move(host)), port_(port), nodeId_(std::move(nodeId)), nodeToken_(std::move(nodeToken)),
        displayName_(std::move(displayName)), expectedPinHex_(std::move(expectedPin)) {}

    ~EdgeNodeApp() { stop(); }

    bool start() {
        if (nodeId_.empty() || nodeToken_.empty()) return false;
        std::string resolvedHost;
        sock_ = connect_to_host(host_, port_, &resolvedHost);
        if (sock_ == INVALID_SOCKET) return false;
        if (!client_handshake(sock_, chan_, host_, port_, expectedPinHex_, serverPinHex_)) return false;

        NodeAuth na{};
        copy_trunc_cstr(na.nodeId, nodeId_);
        copy_trunc_cstr(na.token, nodeToken_);
        copy_trunc_cstr(na.displayName, displayName_);

        {
            std::lock_guard<std::mutex> lock(sendMtx_);
            if (!secure_send_packet(sock_, chan_, PKT_NODE_AUTH, &na, sizeof(na))) return false;
        }

        recvThread_ = std::thread([this] { recv_loop(); });
        log_line("edge connected to authority " + host_ + ":" + std::to_string(port_) + " as " + nodeId_ + " (server pin " + serverPinHex_ + ")");
        return true;
    }

    void wait() {
        if (recvThread_.joinable()) recvThread_.join();
    }

    void stop() {
        if (stopRequested_.exchange(true)) return;
        close_socket_quiet(sock_);
        if (recvThread_.joinable()) recvThread_.join();
    }

private:
    void recv_loop() {
        while (!stopRequested_) {
            PacketHeader hdr{};
            std::vector<uint8_t> payload;
            if (!secure_recv_packet(sock_, chan_, hdr, payload)) break;
            if (hdr.type == PKT_PING) {
                std::lock_guard<std::mutex> lock(sendMtx_);
                secure_send_packet(sock_, chan_, PKT_PONG, nullptr, 0);
            }
            else if (hdr.type == PKT_SYSTEM_NOTICE || hdr.type == PKT_MESSAGE) {
                std::string s(reinterpret_cast<const char*>(payload.data()), payload.size());
                std::cout << s << std::endl;
            }
        }
        stopRequested_ = true;
        close_socket_quiet(sock_);
    }

    std::string host_;
    uint16_t port_{};
    std::string nodeId_;
    std::string nodeToken_;
    std::string displayName_;
    std::string expectedPinHex_;
    std::string serverPinHex_;

    SOCKET sock_ = INVALID_SOCKET;
    SecureChannel chan_;
    std::mutex sendMtx_;
    std::atomic<bool> stopRequested_{ false };
    std::thread recvThread_;
};

class NodeHostApp {
public:
    NodeHostApp(std::string authorityHost, uint16_t authorityPort, uint16_t localListenPort,
        std::string nodeId, std::string nodeToken, std::string displayName, std::string expectedAuthorityPin)
        : authorityHost_(std::move(authorityHost)),
        authorityPort_(authorityPort),
        localListenPort_(localListenPort),
        nodeId_(std::move(nodeId)),
        nodeToken_(std::move(nodeToken)),
        displayName_(std::move(displayName)),
        expectedAuthorityPinHex_(std::move(expectedAuthorityPin)) {}

    ~NodeHostApp() { stop(); }

    bool start() {
        if (authorityHost_.empty() || authorityPort_ == 0 || localListenPort_ == 0 || nodeId_.empty() || nodeToken_.empty()) {
            return false;
        }

        if (!identity_.load_or_create(node_identity_path())) return false;
        if (!identity_.public_pin_sha256(localServerPinHex_)) return false;
        log_line("node local identity pin: " + localServerPinHex_);

        control_ = std::make_unique<EdgeNodeApp>(authorityHost_, authorityPort_, nodeId_, nodeToken_,
            displayName_.empty() ? nodeId_ : displayName_,
            expectedAuthorityPinHex_);
        if (!control_->start()) return false;

        listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenSock_ == INVALID_SOCKET) return false;

        int one = 1;
        setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(localListenPort_);
        addr.sin_addr.s_addr = INADDR_ANY;
        if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        if (listen(listenSock_, 32) != 0) return false;

        acceptThread_ = std::thread([this] { accept_loop(); });
        log_line("node relay listening for local clients on 0.0.0.0:" + std::to_string(localListenPort_) +
            " and forwarding to authority " + authorityHost_ + ":" + std::to_string(authorityPort_));
        return true;
    }

    void wait() {
        if (acceptThread_.joinable()) acceptThread_.join();
    }

    void stop() {
        if (stopRequested_.exchange(true)) return;

        close_socket_quiet(listenSock_);
        if (control_) control_->stop();

        if (acceptThread_.joinable()) acceptThread_.join();

        std::lock_guard<std::mutex> lock(workerThreadsMtx_);
        for (auto& t : workerThreads_) {
            if (t.joinable()) t.join();
        }
        workerThreads_.clear();
    }

private:
    static std::string sanitize_component(std::string s) {
        for (char& c : s) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (!std::isalnum(uc) && c != '_' && c != '-' && c != '.') c = '_';
        }
        if (s.empty()) s = "node";
        return s;
    }

    std::string node_identity_path() const {
        const std::string dir = appdata_base_dir();
        ensure_directory_chain(dir);
        return dir + "\\node_identity_" + sanitize_component(nodeId_) + ".key";
    }

    void accept_loop() {
        while (!stopRequested_) {
            sockaddr_in clientAddr{};
            int len = sizeof(clientAddr);
            SOCKET s = accept(listenSock_, reinterpret_cast<sockaddr*>(&clientAddr), &len);
            if (s == INVALID_SOCKET) {
                if (!stopRequested_) std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            apply_socket_options(s);
            std::lock_guard<std::mutex> lock(workerThreadsMtx_);
            workerThreads_.emplace_back(&NodeHostApp::handle_local_client, this, s, clientAddr);
        }
    }

    static void send_notice_best_effort(SOCKET sock, SecureChannel& chan, std::mutex& sendMtx, const std::string& msg) {
        std::lock_guard<std::mutex> lock(sendMtx);
        secure_send_packet(sock, chan, PKT_SYSTEM_NOTICE, msg.data(), static_cast<uint32_t>(msg.size()));
    }

    void handle_local_client(SOCKET localSock, sockaddr_in clientAddr) {
        SecureChannel localChan;
        std::mutex localSendMtx;
        SOCKET authoritySock = INVALID_SOCKET;
        SecureChannel authorityChan;
        std::mutex authoritySendMtx;

        char ipbuf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &clientAddr.sin_addr, ipbuf, sizeof(ipbuf));
        log_line(std::string("node local client from ") + ipbuf + ":" + std::to_string(ntohs(clientAddr.sin_port)));

        if (!server_handshake(localSock, localChan, identity_)) {
            close_socket_quiet(localSock);
            return;
        }

        std::string resolvedHost;
        authoritySock = connect_to_host(authorityHost_, authorityPort_, &resolvedHost);
        if (authoritySock == INVALID_SOCKET) {
            send_notice_best_effort(localSock, localChan, localSendMtx, "authority unavailable");
            close_socket_quiet(localSock);
            return;
        }

        std::string seenAuthorityPin;
        if (!client_handshake(authoritySock, authorityChan, authorityHost_, authorityPort_,
            expectedAuthorityPinHex_, seenAuthorityPin)) {
            send_notice_best_effort(localSock, localChan, localSendMtx, "authority handshake failed");
            close_socket_quiet(authoritySock);
            close_socket_quiet(localSock);
            return;
        }

        ProxyAuth pa{};
        copy_trunc_cstr(pa.nodeId, nodeId_);
        copy_trunc_cstr(pa.token, nodeToken_);
        copy_trunc_cstr(pa.displayName, displayName_.empty() ? nodeId_ : displayName_);

        {
            std::lock_guard<std::mutex> lock(authoritySendMtx);
            if (!secure_send_packet(authoritySock, authorityChan, PKT_PROXY_AUTH, &pa, sizeof(pa))) {
                send_notice_best_effort(localSock, localChan, localSendMtx, "proxy auth failed");
                close_socket_quiet(authoritySock);
                close_socket_quiet(localSock);
                return;
            }
        }

        std::atomic<bool> closing{ false };

        auto forward_loop = [&](bool localToAuthority) {
            SOCKET& srcSock = localToAuthority ? localSock : authoritySock;
            SOCKET& dstSock = localToAuthority ? authoritySock : localSock;
            SecureChannel& srcChan = localToAuthority ? localChan : authorityChan;
            SecureChannel& dstChan = localToAuthority ? authorityChan : localChan;
            std::mutex& dstMtx = localToAuthority ? authoritySendMtx : localSendMtx;

            while (!closing.load()) {
                PacketHeader hdr{};
                std::vector<uint8_t> payload;
                if (!secure_recv_packet(srcSock, srcChan, hdr, payload)) break;

                {
                    std::lock_guard<std::mutex> lock(dstMtx);
                    if (!secure_send_packet(dstSock, dstChan, hdr.type,
                        payload.empty() ? nullptr : payload.data(),
                        static_cast<uint32_t>(payload.size()))) {
                        break;
                    }
                }
            }

            closing = true;
            close_socket_quiet(localSock);
            close_socket_quiet(authoritySock);
        };

        std::thread t1(forward_loop, true);
        std::thread t2(forward_loop, false);
        t1.join();
        t2.join();

        log_line("node local client disconnected");
    }

    std::string authorityHost_;
    uint16_t authorityPort_{};
    uint16_t localListenPort_{};
    std::string nodeId_;
    std::string nodeToken_;
    std::string displayName_;
    std::string expectedAuthorityPinHex_;
    std::string localServerPinHex_;

    EcdsaP256Identity identity_;
    SOCKET listenSock_ = INVALID_SOCKET;
    std::unique_ptr<EdgeNodeApp> control_;
    std::thread acceptThread_;
    std::mutex workerThreadsMtx_;
    std::vector<std::thread> workerThreads_;
    std::atomic<bool> stopRequested_{ false };
};


// -------------------------
// UDP / Voice / Video / Web scaffolds
// -------------------------
// These are kept here because you asked for everything in one file.
// They are intentionally marked as scaffolds, not presented as complete.

struct UdpMediaHeader {
    uint32_t type = PKT_UDP_DATA;
    uint32_t sequence = 0;
    uint64_t timestamp = 0;
    uint32_t payloadSize = 0;
};

struct VoiceFrameScaffold {
    uint32_t frameId = 0;
    uint32_t sampleCount = 0;
    int16_t samples[320]{};
};

struct VideoFrameScaffold {
    uint32_t frameId = 0;
    uint32_t size = 0;
    uint8_t data[1]{};
};

static void udp_engine_scaffold_note() {
    // Placeholder for later direct peer media transport, NAT punch, jitter buffer, and media encode/decode.
    // This single-file delivery keeps the hooks visible without pretending the full stack is complete.
}

static void websocket_gateway_scaffold_note() {
    // Placeholder for a future RFC6455 server, handshake, masking, framing, and browser signalling bridge.
}

static bool init_winsock() {
    WSADATA wsa{};
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
}

static BOOL WINAPI console_ctrl_handler(DWORD type) {
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        gShutdownRequested = true;
        return TRUE;
    default:
        return FALSE;
    }
}

static void print_usage() {
    std::cout
        << "Usage:\n"
        << "  securecomm_platform_single.exe authority [hub_port] [http_port]\n"
        << "  securecomm_platform_single.exe client <host_or_ip> <hub_port> <room_id> <password> [name] [--pin <64-hex-pin>]\n"
        << "  securecomm_platform_single.exe edge <authority_host_or_ip> <hub_port> <node_id> <node_token> [display_name] [--pin <64-hex-pin>]\n"
        << "  securecomm_platform_single.exe node <authority_host_or_ip> <hub_port> <local_listen_port> <node_id> <node_token> [display_name] [--pin <64-hex-pin>]\n"
        << "\nClient commands:\n"
        << "  /join <room> <password>\n"
        << "  /sendfile C:\\path\\to\\file.bin\n"
        << "  /pin\n"
        << "  /quit\n";
}

int main(int argc, char** argv) {
    if (!init_winsock()) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }
    gLogger.init(appdata_base_dir());

    if (argc < 2) {
        print_usage();
        WSACleanup();
        return 1;
    }

    const std::string mode = argv[1];

    if (mode == "authority" || mode == "server") {
        uint16_t hubPort = static_cast<uint16_t>(cfg::kDefaultHubPort);
        uint16_t httpPort = static_cast<uint16_t>(cfg::kDefaultHttpPort);
        if (argc >= 3 && !parse_port(argv[2], hubPort)) {
            std::cerr << "invalid hub port\n";
            WSACleanup();
            return 1;
        }
        if (argc >= 4 && !parse_port(argv[3], httpPort)) {
            std::cerr << "invalid http port\n";
            WSACleanup();
            return 1;
        }

        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

        HubServer hub(hubPort, httpPort);
        if (!hub.start()) {
            std::cerr << "failed to start hub\n";
            WSACleanup();
            return 1;
        }

        std::cout << "Press Ctrl+C to stop.\n";
        while (!gShutdownRequested.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        hub.stop();
        WSACleanup();
        return 0;
    }

    if (mode == "client") {
        if (argc < 6) {
            print_usage();
            WSACleanup();
            return 1;
        }

        uint16_t port = 0;
        if (!parse_port(argv[3], port)) {
            std::cerr << "invalid hub port\n";
            WSACleanup();
            return 1;
        }

        const std::string host = trim_copy(argv[2]);
        const std::string room = trim_copy(argv[4]);
        const std::string password = trim_copy(argv[5]);
        std::string name = (argc >= 7 && std::string(argv[6]) != "--pin") ? trim_copy(argv[6]) : std::string();
        std::string pinHex;

        for (int i = 6; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--pin" && i + 1 < argc) {
                pinHex = trim_copy(argv[i + 1]);
                ++i;
            }
        }

        if (host.empty() || room.empty() || password.empty()) {
            std::cerr << "host, room_id, and password must not be empty\n";
            WSACleanup();
            return 1;
        }
        if (!pinHex.empty() && pinHex.size() != cfg::kPinHexLen) {
            std::cerr << "pin must be 64 hex chars\n";
            WSACleanup();
            return 1;
        }

        ClientApp app(host, port, room, password, name, pinHex);
        if (!app.start()) {
            std::cerr << "failed to start client\n";
            WSACleanup();
            return 1;
        }

        app.wait();
        WSACleanup();
        return 0;
    }


    if (mode == "edge") {
        if (argc < 6) {
            print_usage();
            WSACleanup();
            return 1;
        }

        uint16_t port = 0;
        if (!parse_port(argv[3], port)) {
            std::cerr << "invalid hub port\n";
            WSACleanup();
            return 1;
        }

        const std::string host = trim_copy(argv[2]);
        const std::string nodeId = trim_copy(argv[4]);
        const std::string nodeToken = trim_copy(argv[5]);
        std::string displayName = (argc >= 7 && std::string(argv[6]) != "--pin") ? trim_copy(argv[6]) : nodeId;
        std::string pinHex;

        for (int i = 6; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--pin" && i + 1 < argc) {
                pinHex = trim_copy(argv[i + 1]);
                ++i;
            }
        }

        EdgeNodeApp app(host, port, nodeId, nodeToken, displayName, pinHex);
        if (!app.start()) {
            std::cerr << "failed to start edge node\n";
            WSACleanup();
            return 1;
        }

        app.wait();
        WSACleanup();
        return 0;
    }


    if (mode == "node") {
        if (argc < 7) {
            print_usage();
            WSACleanup();
            return 1;
        }

        uint16_t authorityPort = 0;
        uint16_t localListenPort = 0;
        if (!parse_port(argv[3], authorityPort)) {
            std::cerr << "invalid hub port\n";
            WSACleanup();
            return 1;
        }
        if (!parse_port(argv[4], localListenPort)) {
            std::cerr << "invalid local listen port\n";
            WSACleanup();
            return 1;
        }

        const std::string authorityHost = trim_copy(argv[2]);
        const std::string nodeId = trim_copy(argv[5]);
        const std::string nodeToken = trim_copy(argv[6]);
        std::string displayName = (argc >= 8 && std::string(argv[7]) != "--pin") ? trim_copy(argv[7]) : nodeId;
        std::string pinHex;

        for (int i = 7; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--pin" && i + 1 < argc) {
                pinHex = trim_copy(argv[i + 1]);
                ++i;
            }
        }

        if (authorityHost.empty() || nodeId.empty() || nodeToken.empty()) {
            std::cerr << "authority host, node_id, and node_token must not be empty\n";
            WSACleanup();
            return 1;
        }
        if (!pinHex.empty() && pinHex.size() != cfg::kPinHexLen) {
            std::cerr << "pin must be 64 hex chars\n";
            WSACleanup();
            return 1;
        }

        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

        NodeHostApp app(authorityHost, authorityPort, localListenPort, nodeId, nodeToken, displayName, pinHex);
        if (!app.start()) {
            std::cerr << "failed to start node relay\n";
            WSACleanup();
            return 1;
        }

        while (!gShutdownRequested.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        app.stop();
        WSACleanup();
        return 0;
    }

    print_usage();
    WSACleanup();
    return 1;
}
