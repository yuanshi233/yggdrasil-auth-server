#include "utils/UUIDHelper.hpp"
#include <random>
#include <sstream>
#include <iomanip>
#include <algorithm>

std::string UUIDHelper::generateUUID() {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<uint64_t> dis;

    uint64_t a = dis(gen);
    uint64_t b = dis(gen);

    // 设置 UUID version 4 和 variant 1 (RFC 4122)
    a = (a & 0xFFFFFFFFFFFF0FFFULL) | 0x0000000000004000ULL;
    b = (b & 0x3FFFFFFFFFFFFFFFULL) | 0x8000000000000000ULL;

    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    ss << std::setw(8)  << ((a >> 32) & 0xFFFFFFFF);
    ss << std::setw(4)  << ((a >> 16) & 0xFFFF);
    ss << std::setw(4)  << (a & 0xFFFF);
    ss << std::setw(4)  << ((b >> 48) & 0xFFFF);
    ss << std::setw(12) << (b & 0xFFFFFFFFFFFF);

    std::string uuid = ss.str();
    // 移除连字符（Yggdrasil 规范为无连字符 UUID 字符串）
    uuid.erase(std::remove(uuid.begin(), uuid.end(), '-'), uuid.end());
    return uuid;
}