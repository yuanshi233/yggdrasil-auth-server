#include "utils/TokenManager.hpp"
#include "utils/UUIDHelper.hpp"
#include <random>
#include <sstream>
#include <iomanip>
#include <algorithm>

TokenManager::TokenManager(unsigned expireMinutes, unsigned sessionExpire)
    : expireMinutes_(expireMinutes), sessionExpireMinutes_(sessionExpire) {}

std::string TokenManager::generateRandomHex(int length) {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<unsigned long long> dis;
    std::stringstream ss;
    int nibbles = length * 2;
    while (nibbles > 0) {
        unsigned long long val = dis(gen);
        for (int i = 0; i < 16 && nibbles > 0; ++i, nibbles--) {
            ss << std::hex << std::setw(1) << ((val >> (i * 4)) & 0xF);
        }
    }
    return ss.str().substr(0, length);
}

Token TokenManager::createToken(const std::string& userId, const std::string& clientToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    Token token;
    token.accessToken = generateRandomHex(32);
    token.clientToken = clientToken.empty() ? generateRandomHex(16) : clientToken;
    token.userId = userId;
    token.createdAt = std::chrono::steady_clock::now();
    tokens_[token.accessToken] = token;
    return token;
}

std::string TokenManager::validateToken(const std::string& accessToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tokens_.find(accessToken);
    if (it == tokens_.end()) return "";
    auto age = std::chrono::duration_cast<std::chrono::minutes>(
        std::chrono::steady_clock::now() - it->second.createdAt).count();
    if (age > static_cast<long long>(expireMinutes_)) {
        tokens_.erase(it);
        return "";
    }
    return it->second.userId;
}

Token TokenManager::refreshToken(const std::string& accessToken, const std::string& clientToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tokens_.find(accessToken);
    if (it == tokens_.end() || it->second.clientToken != clientToken) {
        throw std::runtime_error("Invalid token or clientToken mismatch");
    }
    // 删除旧令牌
    std::string userId = it->second.userId;
    tokens_.erase(it);
    // 创建新令牌（保留原 clientToken）
    Token newToken;
    newToken.accessToken = generateRandomHex(32);
    newToken.clientToken = clientToken;
    newToken.userId = userId;
    newToken.createdAt = std::chrono::steady_clock::now();
    tokens_[newToken.accessToken] = newToken;
    return newToken;
}

bool TokenManager::invalidateToken(const std::string& accessToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tokens_.find(accessToken);
    if (it == tokens_.end()) return false;
    tokens_.erase(it);
    return true;
}

void TokenManager::invalidateUser(const std::string& userId) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = tokens_.begin(); it != tokens_.end(); ) {
        if (it->second.userId == userId) {
            it = tokens_.erase(it);
        } else {
            ++it;
        }
    }
}

bool TokenManager::isSessionValid(const std::string& username, const std::string& serverId) {
    // 此实现为了简单，假定 session 存在即有效，实际应记录 serverId 并检查时效
    return true; // 由 AuthServiceImpl 维护
}