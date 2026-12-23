// Exact integer noise for differential privacy (no floating point).
#pragma once
#include <cstdint>

namespace pm {

// Returns y with probability proportional to exp(-|y| * s / t).
std::int64_t discrete_laplace(std::uint64_t s, std::uint64_t t);

}  // namespace pm
