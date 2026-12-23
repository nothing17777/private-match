// Length-prefixed frames over TCP on 127.0.0.1, with a deadline per frame.
#pragma once
#include <utility>

#include "wire.hpp"

namespace pm {

// Frame = 4-byte payload length, 1-byte type, payload.
class Connection {
public:
    Connection(int fd, int timeout_ms);
    Connection(Connection&& other) noexcept;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection();

    void send(Msg type, const Bytes& payload);
    Bytes receive(Msg expected);
    std::uint64_t bytes_sent() const { return sent_; }

    std::vector<std::pair<Msg, Bytes>>* tap = nullptr;  // records sent frames

private:
    int fd_;
    int timeout_ms_;
    std::uint64_t sent_ = 0;
};

class Listener {
public:
    explicit Listener(std::uint16_t port);  // 0 = pick a free port
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;
    ~Listener();
    std::uint16_t port() const { return port_; }
    Connection accept(int timeout_ms);

private:
    int fd_;
    std::uint16_t port_;
};

Connection connect_local(std::uint16_t port, int timeout_ms);

// Two connected ends inside one process (tests and tools).
std::pair<Connection, Connection> tcp_pair(int timeout_ms);
std::pair<Connection, Connection> socket_pair(int timeout_ms);

}  // namespace pm
