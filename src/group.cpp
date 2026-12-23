#include "group.hpp"

#include <sodium.h>

#include <algorithm>
#include <exception>
#include <mutex>
#include <thread>

namespace pm {

void init_crypto() {
    if (sodium_init() < 0) throw std::runtime_error("libsodium failed to initialise");
}

Point hash_to_point(const Session& session, const std::string& id) {
    static const char domain[] = "private-match/v1/id";
    std::uint8_t wide[crypto_hash_sha512_BYTES];
    crypto_hash_sha512_state st;
    crypto_hash_sha512_init(&st);
    crypto_hash_sha512_update(&st, reinterpret_cast<const std::uint8_t*>(domain), sizeof domain);
    // The session value makes masked IDs from different runs unlinkable.
    crypto_hash_sha512_update(&st, session.data(), session.size());
    crypto_hash_sha512_update(&st, reinterpret_cast<const std::uint8_t*>(id.data()), id.size());
    crypto_hash_sha512_final(&st, wide);
    Point p;
    crypto_core_ristretto255_from_hash(p.data(), wide);  // nobody knows its discrete log
    return p;
}

Scalar random_scalar() {
    Scalar k;
    crypto_core_ristretto255_scalar_random(k.data());
    return k;
}

Point mul(const Scalar& k, const Point& p) {
    Point out;
    if (crypto_scalarmult_ristretto255(out.data(), k.data(), p.data()) != 0)
        throw ProtocolError("invalid group element");
    return out;
}

Point add(const Point& p, const Point& q) {
    Point out;
    if (crypto_core_ristretto255_add(out.data(), p.data(), q.data()) != 0)
        throw ProtocolError("invalid group element");
    return out;
}

Point sub(const Point& p, const Point& q) {
    Point out;
    if (crypto_core_ristretto255_sub(out.data(), p.data(), q.data()) != 0)
        throw ProtocolError("invalid group element");
    return out;
}

bool valid_point(const Point& p) {
    // The identity is a legal encoding, but an honest peer never sends it.
    return crypto_core_ristretto255_is_valid_point(p.data()) == 1 && sodium_is_zero(p.data(), p.size()) == 0;
}

std::uint64_t uniform_below(std::uint64_t n) {
    if (n < 2) return 0;
    // Reject the top partial block so every result is equally likely.
    const std::uint64_t limit = UINT64_MAX - UINT64_MAX % n;
    std::uint64_t x;
    do {
        randombytes_buf(&x, sizeof x);
    } while (x >= limit);
    return x % n;
}

void parallel_for(std::size_t n, unsigned threads, const std::function<void(std::size_t)>& fn) {
    const std::size_t workers = std::min<std::size_t>(std::max(1u, threads), n);
    if (workers <= 1) {
        for (std::size_t i = 0; i < n; ++i) fn(i);
        return;
    }
    std::exception_ptr error;
    std::mutex lock;
    std::vector<std::thread> pool;
    for (std::size_t w = 0; w < workers; ++w) {
        pool.emplace_back([&, w] {
            try {
                for (std::size_t i = w; i < n; i += workers) fn(i);
            } catch (...) {
                std::lock_guard<std::mutex> guard(lock);
                error = std::current_exception();
            }
        });
    }
    for (auto& t : pool) t.join();
    if (error) std::rethrow_exception(error);
}

}  // namespace pm
