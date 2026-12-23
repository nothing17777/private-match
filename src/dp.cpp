// Sampler from Canonne, Kamath, Steinke, "The Discrete Gaussian for
// Differential Privacy", NeurIPS 2020 (arXiv:2004.00010), section 5.
// Floating-point Laplace samplers can leak through rounding; this one cannot.
#include "dp.hpp"

#include "group.hpp"

namespace pm {
namespace {

// True with probability exp(-num/den), for 0 <= num <= den.
bool bernoulli_exp(std::uint64_t num, std::uint64_t den) {
    std::uint64_t k = 1;
    while (uniform_below(den * k) < num) ++k;
    return k % 2 == 1;
}

}  // namespace

std::int64_t discrete_laplace(std::uint64_t s, std::uint64_t t) {
    if (s == 0 || t == 0) throw ProtocolError("noise parameters must be positive");
    for (;;) {
        const std::uint64_t u = uniform_below(t);
        if (!bernoulli_exp(u, t)) continue;
        std::uint64_t v = 0;
        while (bernoulli_exp(1, 1)) ++v;
        const auto y = static_cast<std::int64_t>((u + t * v) / s);
        const bool negative = uniform_below(2) == 1;
        if (negative && y == 0) continue;  // otherwise zero would be counted twice
        return negative ? -y : y;
    }
}

}  // namespace pm
