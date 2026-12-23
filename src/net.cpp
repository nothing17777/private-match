#include "net.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <thread>

namespace pm {
namespace {

using Clock = std::chrono::steady_clock;

#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_DONTWAIT | MSG_NOSIGNAL;  // no SIGPIPE on Linux
#else
constexpr int kSendFlags = MSG_DONTWAIT;
#endif

void wait_for(int fd, short events, Clock::time_point deadline) {
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (left <= 0) throw ProtocolError("timed out waiting for the peer");
        pollfd p{fd, events, 0};
        const int rc = ::poll(&p, 1, static_cast<int>(left));
        if (rc > 0) return;
        if (rc < 0 && errno != EINTR) throw ProtocolError("poll failed");
    }
}

// One deadline for the whole buffer, so a peer cannot stall us byte by byte.
void transfer(int fd, std::uint8_t* data, std::size_t n, bool sending, Clock::time_point deadline) {
    while (n > 0) {
        wait_for(fd, sending ? POLLOUT : POLLIN, deadline);
        const ssize_t rc = sending ? ::send(fd, data, n, kSendFlags) : ::recv(fd, data, n, MSG_DONTWAIT);
        if (rc == 0 && !sending) throw ProtocolError("peer closed the connection");
        if (rc < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            throw ProtocolError(std::string("connection error: ") + std::strerror(errno));
        }
        data += rc;
        n -= static_cast<std::size_t>(rc);
    }
}

int new_socket() {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw ProtocolError("cannot create socket");
    return fd;
}

sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // never reachable from the network
    return a;
}

}  // namespace

Connection::Connection(int fd, int timeout_ms) : fd_(fd), timeout_ms_(timeout_ms) {
    const int one = 1;
    ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    ::setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);  // macOS
#endif
}

Connection::Connection(Connection&& other) noexcept
    : tap(other.tap), fd_(std::exchange(other.fd_, -1)), timeout_ms_(other.timeout_ms_), sent_(other.sent_) {}

Connection::~Connection() {
    if (fd_ >= 0) ::close(fd_);
}

void Connection::send(Msg type, const Bytes& payload) {
    if (payload.size() > max_payload(type)) throw ProtocolError("message is too large to send");
    Bytes frame(5);
    for (std::size_t i = 0; i < 4; ++i) frame[i] = static_cast<std::uint8_t>(payload.size() >> (24 - 8 * i));
    frame[4] = static_cast<std::uint8_t>(type);
    frame.insert(frame.end(), payload.begin(), payload.end());
    transfer(fd_, frame.data(), frame.size(), true, Clock::now() + std::chrono::milliseconds(timeout_ms_));
    sent_ += frame.size();
    if (tap) tap->emplace_back(type, payload);
}

Bytes Connection::receive(Msg expected) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms_);
    std::uint8_t header[5];
    transfer(fd_, header, sizeof header, false, deadline);
    std::size_t length = 0;
    for (int i = 0; i < 4; ++i) length = (length << 8) | header[i];
    // Check type and size before allocating anything.
    if (header[4] != static_cast<std::uint8_t>(expected)) throw ProtocolError("unexpected message type");
    if (length > max_payload(expected)) throw ProtocolError("message is too large");
    Bytes payload(length);
    transfer(fd_, payload.data(), length, false, deadline);
    return payload;
}

Listener::Listener(std::uint16_t port) : fd_(new_socket()), port_(port) {
    const int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr = loopback(port);
    socklen_t len = sizeof addr;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), len) != 0 || ::listen(fd_, 8) != 0 ||
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        ::close(fd_);
        throw ProtocolError(std::string("cannot listen: ") + std::strerror(errno));
    }
    port_ = ntohs(addr.sin_port);
}

Listener::~Listener() { ::close(fd_); }

Connection Listener::accept(int timeout_ms) {
    wait_for(fd_, POLLIN, Clock::now() + std::chrono::milliseconds(timeout_ms));
    const int fd = ::accept(fd_, nullptr, nullptr);
    if (fd < 0) throw ProtocolError("accept failed");
    return Connection(fd, timeout_ms);
}

Connection connect_local(std::uint16_t port, int timeout_ms) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const int fd = new_socket();
        sockaddr_in addr = loopback(port);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) return Connection(fd, timeout_ms);
        ::close(fd);
        if (Clock::now() > deadline) throw ProtocolError("cannot connect to the peer");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));  // peer may still be starting
    }
}

std::pair<Connection, Connection> tcp_pair(int timeout_ms) {
    Listener listener(0);
    Connection client = connect_local(listener.port(), timeout_ms);  // completes into the backlog
    return {listener.accept(timeout_ms), std::move(client)};
}

std::pair<Connection, Connection> socket_pair(int timeout_ms) {
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) throw ProtocolError("cannot create socket pair");
    return {Connection(fds[0], timeout_ms), Connection(fds[1], timeout_ms)};
}

}  // namespace pm
