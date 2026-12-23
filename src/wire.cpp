#include "wire.hpp"

#include <algorithm>
#include <set>

namespace pm {
namespace {

constexpr std::uint8_t kMagic[4] = {'P', 'M', 'v', '1'};

void put_u(Bytes& out, std::uint64_t v, int bytes) {  // big-endian
    for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void put_point(Bytes& out, const Point& p) { out.insert(out.end(), p.begin(), p.end()); }

// Cursor over untrusted input: every read is bounds-checked.
struct Reader {
    View in;

    View take(std::size_t n) {
        if (in.size() < n) throw ProtocolError("message is truncated");
        View head = in.first(n);
        in = in.subspan(n);
        return head;
    }
    std::uint64_t u(int bytes) {
        std::uint64_t v = 0;
        for (auto b : take(static_cast<std::size_t>(bytes))) v = (v << 8) | b;
        return v;
    }
    Point point() {
        Point p;
        View v = take(p.size());
        std::copy(v.begin(), v.end(), p.begin());
        if (!valid_point(p)) throw ProtocolError("invalid group element");
        return p;
    }
    // Reads an item count and checks it against the bytes actually present,
    // so a forged count cannot make us allocate memory.
    std::size_t count(std::size_t item_size) {
        const std::uint64_t n = u(4);
        if (n > kMaxItems) throw ProtocolError("too many items");
        if (in.size() != n * item_size) throw ProtocolError("length does not match item count");
        return static_cast<std::size_t>(n);
    }
    void done() const {
        if (!in.empty()) throw ProtocolError("unexpected bytes after message");
    }
};

// An honest peer has no duplicates, and duplicates would distort the count.
void require_distinct(std::set<Point>& seen, const Point& p) {
    if (!seen.insert(p).second) throw ProtocolError("duplicate group element");
}

}  // namespace

std::size_t max_payload(Msg type) {
    switch (type) {
        case Msg::Hello: return 46;
        case Msg::PublicKey: return 32;
        case Msg::Masked:
        case Msg::Doubled: return 4 + kMaxItems * 32;
        case Msg::StoreSet: return 4 + kMaxItems * 96;
        case Msg::Aggregate: return 8 + 64;
        case Msg::Result: return 8;
    }
    throw ProtocolError("unknown message type");
}

Bytes encode_hello(const Hello& h) {
    Bytes out(std::begin(kMagic), std::end(kMagic));
    out.push_back(static_cast<std::uint8_t>(h.role));
    out.push_back(static_cast<std::uint8_t>(h.mode));
    put_u(out, h.epsilon_milli, 4);
    put_u(out, h.cap, 4);
    out.insert(out.end(), h.seed.begin(), h.seed.end());
    return out;
}

Hello parse_hello(View in) {
    Reader r{in};
    View magic = r.take(4);
    if (!std::equal(magic.begin(), magic.end(), std::begin(kMagic))) throw ProtocolError("wrong protocol version");
    const auto role = r.u(1), mode = r.u(1);
    if (role != 1 && role != 2) throw ProtocolError("unknown role");
    if (mode != 1 && mode != 2) throw ProtocolError("unknown mode");
    Hello h{static_cast<Role>(role), static_cast<Mode>(mode), static_cast<std::uint32_t>(r.u(4)),
            static_cast<std::uint32_t>(r.u(4)), {}};
    if (h.epsilon_milli > kMaxEpsilonMilli) throw ProtocolError("epsilon out of range");
    if (h.cap == 0 || h.cap > kMaxCap) throw ProtocolError("cap out of range");
    View seed = r.take(h.seed.size());
    std::copy(seed.begin(), seed.end(), h.seed.begin());
    r.done();
    return h;
}

Bytes encode_key(const Point& pk) { return Bytes(pk.begin(), pk.end()); }

Point parse_key(View in) {
    Reader r{in};
    Point pk = r.point();
    r.done();
    return pk;
}

Bytes encode_points(const std::vector<Point>& points) {
    Bytes out;
    out.reserve(4 + points.size() * 32);
    put_u(out, points.size(), 4);
    for (const auto& p : points) put_point(out, p);
    return out;
}

std::vector<Point> parse_points(View in) {
    Reader r{in};
    std::vector<Point> out(r.count(32));
    std::set<Point> seen;
    for (auto& p : out) {
        p = r.point();
        require_distinct(seen, p);
    }
    return out;
}

Bytes encode_store_set(const std::vector<StoreItem>& items, Mode mode) {
    Bytes out;
    put_u(out, items.size(), 4);
    for (const auto& item : items) {
        put_point(out, item.id);
        if (mode == Mode::Sum) {
            put_point(out, item.value.a);
            put_point(out, item.value.b);
        }
    }
    return out;
}

std::vector<StoreItem> parse_store_set(View in, Mode mode) {
    Reader r{in};
    std::vector<StoreItem> out(r.count(mode == Mode::Sum ? 96 : 32));
    std::set<Point> seen;
    for (auto& item : out) {
        item.id = r.point();
        require_distinct(seen, item.id);
        if (mode == Mode::Sum) {
            item.value.a = r.point();
            item.value.b = r.point();
        }
    }
    return out;
}

Bytes encode_aggregate(const Aggregate& a) {
    Bytes out;
    put_u(out, static_cast<std::uint64_t>(a.count), 8);
    if (a.sum) {
        put_point(out, a.sum->a);
        put_point(out, a.sum->b);
    }
    return out;
}

Aggregate parse_aggregate(View in, Mode mode) {
    Reader r{in};
    Aggregate a{static_cast<std::int64_t>(r.u(8)), std::nullopt};
    if (mode == Mode::Sum) {
        Point x = r.point();
        Point y = r.point();
        a.sum = Ciphertext{x, y};
    }
    r.done();
    return a;
}

Bytes encode_result(std::int64_t sum) {
    Bytes out;
    put_u(out, static_cast<std::uint64_t>(sum), 8);
    return out;
}

std::int64_t parse_result(View in) {
    Reader r{in};
    const auto v = static_cast<std::int64_t>(r.u(8));
    r.done();
    return v;
}

}  // namespace pm
