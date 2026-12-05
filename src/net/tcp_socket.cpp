#include "quickpay/net/tcp_socket.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
#define closesocket ::close
#endif

#include <atomic>
#include <stdexcept>
#include <utility>

namespace quickpay {

namespace {

#ifdef _WIN32
struct WsaProcessLifetime {
    WsaProcessLifetime() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    }
    ~WsaProcessLifetime() {
        WSACleanup();
    }
};
#endif

void ensure_wsa_initialized() {
#ifdef _WIN32
    static WsaProcessLifetime instance;
    (void)instance;
#endif
}

}

WsaGuard::WsaGuard() {
    ensure_wsa_initialized();
}

WsaGuard::~WsaGuard() = default;

TcpStream::~TcpStream() {
    close();
}

TcpStream::TcpStream(TcpStream&& other) noexcept : sock_(other.sock_) {
    other.sock_ = INVALID_HANDLE_VAL;
}

TcpStream& TcpStream::operator=(TcpStream&& other) noexcept {
    if (this != &other) {
        close();
        sock_ = other.sock_;
        other.sock_ = INVALID_HANDLE_VAL;
    }
    return *this;
}

void TcpStream::close() {
    if (sock_ != INVALID_HANDLE_VAL) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = INVALID_HANDLE_VAL;
    }
}

void TcpStream::set_timeout_ms(int ms) {
    if (!is_open()) return;
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(static_cast<SOCKET>(sock_), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    int nodelay = 1;
    setsockopt(static_cast<SOCKET>(sock_), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
}

bool TcpStream::send_all(const std::string& data) {
    if (!is_open()) return false;
    size_t sent = 0;
    while (sent < data.size()) {
        int n = static_cast<int>(send(static_cast<SOCKET>(sock_), data.data() + sent,
                                      static_cast<int>(data.size() - sent), 0));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool TcpStream::recv_exact(size_t n, std::string& out) {
    out.clear();
    if (!is_open()) return false;
    out.resize(n);
    size_t got = 0;
    while (got < n) {
        int r = static_cast<int>(recv(static_cast<SOCKET>(sock_), &out[got], static_cast<int>(n - got), 0));
        if (r <= 0) {
            out.clear();
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

bool TcpStream::recv_some(size_t max_bytes, std::string& out) {
    out.clear();
    if (!is_open()) return false;
    out.resize(max_bytes);
    int r = static_cast<int>(recv(static_cast<SOCKET>(sock_), &out[0], static_cast<int>(max_bytes), 0));
    if (r <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(r));
    return true;
}

TcpStream TcpStream::connect(const std::string& host, uint16_t port, int timeout_ms) {
    WsaGuard wsa;
    (void)wsa;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        throw std::runtime_error("DNS/address resolution failed for " + host + ":" + port_str);
    }

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        throw std::runtime_error("Failed to create TCP socket");
    }

    TcpStream stream(static_cast<uintptr_t>(s));
    stream.set_timeout_ms(timeout_ms);

    if (::connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0) {
        freeaddrinfo(res);
        throw std::runtime_error("TCP connect failed to " + host + ":" + port_str);
    }
    freeaddrinfo(res);
    return stream;
}

std::string TcpStream::remote_ip() const {
    if (!is_open()) return "";
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (getpeername(static_cast<SOCKET>(sock_), reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
        return "";
    }
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &sa6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return "";
}

TcpListener::~TcpListener() {
    close();
}

void TcpListener::bind_and_listen(const std::string& host, uint16_t port, int backlog) {
    WsaGuard wsa;
    (void)wsa;
    close();

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        throw std::runtime_error("Failed to create listener socket");
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            closesocket(s);
            throw std::invalid_argument("Invalid listen IPv4 address: " + host);
        }
    }

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        throw std::runtime_error("TCP bind failed on port " + std::to_string(port));
    }

    if (listen(s, backlog) != 0) {
        closesocket(s);
        throw std::runtime_error("TCP listen failed");
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
        port_ = ntohs(bound.sin_port);
    } else {
        port_ = port;
    }
    sock_ = static_cast<uintptr_t>(s);
}

void TcpListener::close() {
    if (sock_ != INVALID_HANDLE_VAL) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = INVALID_HANDLE_VAL;
    }
}

TcpStream TcpListener::accept_one(int poll_timeout_ms) {
    if (!is_open()) return TcpStream();

    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(static_cast<SOCKET>(sock_), &readfds);

    timeval tv{};
    tv.tv_sec = poll_timeout_ms / 1000;
    tv.tv_usec = (poll_timeout_ms % 1000) * 1000;

    int sel = select(static_cast<int>(sock_) + 1, &readfds, nullptr, nullptr, &tv);
    if (sel <= 0) return TcpStream();

    SOCKET client = accept(static_cast<SOCKET>(sock_), nullptr, nullptr);
    if (client == INVALID_SOCKET) return TcpStream();
    return TcpStream(static_cast<uintptr_t>(client));
}

}
