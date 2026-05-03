#pragma once
#include "IAuthService.hpp"
#include "utils/TokenManager.hpp"
#include <unordered_map>
#include <mutex>

class AuthServiceImpl : public IAuthService {
public:
    AuthServiceImpl(std::unique_ptr<TokenManager> tokenManager);

    void addUser(const User& user);

    std::optional<AuthResponse> authenticate(const std::string& username,
                                             const std::string& password,
                                             const std::string& clientToken = "") override;
    std::optional<RefreshResponse> refresh(const std::string& accessToken,
                                           const std::string& clientToken) override;
    bool validate(const std::string& accessToken) override;
    bool invalidate(const std::string& accessToken) override;
    bool signout(const std::string& username, const std::string& password) override;
    std::optional<SessionProfile> hasJoined(const std::string& username,
                                            const std::string& serverId) override;
                                            
    std::optional<AuthResponse> registerUser(const std::string& username,
                                              const std::string& password,
                                              const std::string& clientToken = "") override;

private:
    std::unique_ptr<TokenManager> tokenManager_;
    std::unordered_map<std::string, User> users_;
    std::mutex userMutex_;
    std::unordered_map<std::string, std::string> sessions_;
    std::mutex sessionMutex_;
};