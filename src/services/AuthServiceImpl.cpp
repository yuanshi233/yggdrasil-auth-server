#include "services/AuthServiceImpl.hpp"
#include "utils/PasswordHasher.hpp"
#include "utils/UUIDHelper.hpp"
#include <algorithm>
#include <optional>
#include <stdexcept>
#include <iostream>

AuthServiceImpl::AuthServiceImpl(std::unique_ptr<TokenManager> tokenManager)
    : tokenManager_(std::move(tokenManager)) {}

void AuthServiceImpl::addUser(const User& user) {
    std::lock_guard<std::mutex> lock(userMutex_);
    std::string lower = user.username;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    users_[lower] = user;
}

std::optional<AuthResponse> AuthServiceImpl::authenticate(const std::string& username,
                                                          const std::string& password,
                                                          const std::string& clientToken) {
    std::string lowerUser = username;
    std::transform(lowerUser.begin(), lowerUser.end(), lowerUser.begin(), ::tolower);
    std::unique_lock<std::mutex> lock(userMutex_);
    auto it = users_.find(lowerUser);
    if (it == users_.end()) {
        return std::nullopt;
    }
    if (!PasswordHasher::verifyPassword(password, it->second.passwordHash)) {
        return std::nullopt;
    }
    const User& user = it->second;
    lock.unlock();

    Token token = tokenManager_->createToken(user.id, clientToken);
    AuthResponse resp;
    resp.accessToken = token.accessToken;
    resp.clientToken = token.clientToken;
    resp.userId = user.id;
    resp.username = user.username;
    return resp;
}

std::optional<RefreshResponse> AuthServiceImpl::refresh(const std::string& accessToken,
                                                        const std::string& clientToken) {
    try {
        Token newToken = tokenManager_->refreshToken(accessToken, clientToken);
        // 需要查找用户名
        std::lock_guard<std::mutex> lock(userMutex_);
        std::string username;
        for (const auto& pair : users_) {
            if (pair.second.id == newToken.userId) {
                username = pair.second.username;
                break;
            }
        }
        if (username.empty()) {
            return std::nullopt;
        }
        RefreshResponse resp;
        resp.accessToken = newToken.accessToken;
        resp.clientToken = newToken.clientToken;
        resp.userId = newToken.userId;
        resp.username = username;
        return resp;
    } catch (...) {
        return std::nullopt;
    }
}

bool AuthServiceImpl::validate(const std::string& accessToken) {
    return !tokenManager_->validateToken(accessToken).empty();
}

bool AuthServiceImpl::invalidate(const std::string& accessToken) {
    return tokenManager_->invalidateToken(accessToken);
}

bool AuthServiceImpl::signout(const std::string& username, const std::string& password) {
    std::string lowerUser = username;
    std::transform(lowerUser.begin(), lowerUser.end(), lowerUser.begin(), ::tolower);
    std::lock_guard<std::mutex> lock(userMutex_);
    auto it = users_.find(lowerUser);
    if (it == users_.end()) return false;
    if (!PasswordHasher::verifyPassword(password, it->second.passwordHash)) return false;
    tokenManager_->invalidateUser(it->second.id);
    return true;
}

std::optional<SessionProfile> AuthServiceImpl::hasJoined(const std::string& username,
                                                         const std::string& serverId) {
    std::string lower = username;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    std::lock_guard<std::mutex> lock(userMutex_);
    auto it = users_.find(lower);
    if (it == users_.end()) return std::nullopt;

    // 实际应用中应验证 serverId 与之前 join 时传递的相匹配，此处简化为返回用户
    SessionProfile profile;
    profile.id = it->second.id;
    profile.name = it->second.username;
    return profile;
}

std::optional<AuthResponse> AuthServiceImpl::registerUser(const std::string& username,
                                                           const std::string& password,
                                                           const std::string& clientToken) {
    std::string lowerUser = username;
    std::transform(lowerUser.begin(), lowerUser.end(), lowerUser.begin(), ::tolower);
    
    std::unique_lock<std::mutex> lock(userMutex_);
    
    if (users_.find(lowerUser) != users_.end()) {
        std::cout << "[SERVICE] Register refused: user '" << username << "' already exists" << std::endl;
        return std::nullopt;
    }
    
    User newUser;
    newUser.username = username;
    newUser.passwordHash = PasswordHasher::hashPassword(password);
    newUser.id = UUIDHelper::generateUUID();
    users_[lowerUser] = newUser;
    
    std::cout << "[SERVICE] User registered: " << username << " (UUID: " << newUser.id << ")" << std::endl;
    std::cout << "[SERVICE] Total users: " << users_.size() << std::endl;
    
    const User& user = users_[lowerUser];
    lock.unlock();
    
    Token token = tokenManager_->createToken(user.id, clientToken);
    AuthResponse resp;
    resp.accessToken = token.accessToken;
    resp.clientToken = token.clientToken;
    resp.userId = user.id;
    resp.username = user.username;
    return resp;
}