#pragma once
#include <string>
#include <memory>
#include <unordered_map>
#include <mutex>
#include "models/Token.hpp"

class TokenManager {
public:
    TokenManager(unsigned expireMinutes, unsigned sessionExpireMinutes);

    // 生成 accessToken 与 clientToken，并存储绑定 userId
    Token createToken(const std::string& userId, const std::string& clientToken = "");
    // 验证 accessToken 是否有效，返回对应的 userId，若无效则返回空字符串
    std::string validateToken(const std::string& accessToken);
    // 刷新 accessToken（保留 clientToken）
    Token refreshToken(const std::string& accessToken, const std::string& clientToken);
    // 吊销 accessToken
    bool invalidateToken(const std::string& accessToken);
    // 吊销用户所有令牌
    void invalidateUser(const std::string& userId);
    // 检查服务器会话是否仍然有效（用于 hasJoined）
    bool isSessionValid(const std::string& username, const std::string& serverId);
private:
    std::string generateRandomHex(int length);

    std::unordered_map<std::string, Token> tokens_; // accessToken -> Token
    std::mutex mutex_;
    unsigned expireMinutes_;
    unsigned sessionExpireMinutes_;
};