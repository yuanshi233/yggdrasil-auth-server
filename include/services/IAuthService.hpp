#pragma once
#include <string>
#include <optional>
#include "models/User.hpp"
#include "models/Token.hpp"

struct AuthResponse {
    std::string accessToken;
    std::string clientToken;
    std::string userId;       // UUID
    std::string username;
    // 可选 availableProfiles，此处省略
};

struct RefreshResponse {
    std::string accessToken;
    std::string clientToken;
    std::string userId;
    std::string username;
};

struct SessionProfile {
    std::string id;
    std::string name;
    // properties ...
};

class IAuthService {
public:
    virtual ~IAuthService() = default;

    // 认证：返回 AuthResponse；失败返回 nullopt
    virtual std::optional<AuthResponse> authenticate(const std::string& username,
                                                     const std::string& password,
                                                     const std::string& clientToken = "") = 0;
    // 刷新令牌
    virtual std::optional<RefreshResponse> refresh(const std::string& accessToken,
                                                   const std::string& clientToken) = 0;
    // 验证令牌（无返回体，状态码 204/403）
    virtual bool validate(const std::string& accessToken) = 0;
    // 吊销令牌
    virtual bool invalidate(const std::string& accessToken) = 0;
    // 登出（吊销用户所有令牌）
    virtual bool signout(const std::string& username, const std::string& password) = 0;
    // 会话检查
    virtual std::optional<SessionProfile> hasJoined(const std::string& username,
                                                    const std::string& serverId) = 0;

    // 新增：注册
    virtual std::optional<AuthResponse> registerUser(const std::string& username,
                                                      const std::string& password,
                                                      const std::string& clientToken = "") = 0;
};