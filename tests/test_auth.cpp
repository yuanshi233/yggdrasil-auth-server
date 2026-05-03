#include <cassert>
#include <iostream>
#include "services/AuthServiceImpl.hpp"
#include "utils/TokenManager.hpp"
#include "utils/PasswordHasher.hpp"
#include "utils/UUIDHelper.hpp"
#include "models/User.hpp"

int main() {
    // 准备
    auto tokenMgr = std::make_unique<TokenManager>(120, 5);
    AuthServiceImpl auth(std::move(tokenMgr));

    // 创建测试用户
    User u;
    u.username = "test";
    u.passwordHash = PasswordHasher::hashPassword("secret");
    u.id = UUIDHelper::generateUUID();
    auth.addUser(u);

    // 测试认证
    auto resp = auth.authenticate("test", "secret");
    assert(resp.has_value());
    assert(resp->username == "test");
    std::string accessToken = resp->accessToken;
    std::string clientToken = resp->clientToken;
    std::cout << "Authenticate success, token: " << accessToken << std::endl;

    // 测试验证
    assert(auth.validate(accessToken));

    // 测试刷新
    auto refreshResp = auth.refresh(accessToken, clientToken);
    assert(refreshResp.has_value());
    std::string newAccess = refreshResp->accessToken;
    assert(auth.validate(newAccess));
    // 旧令牌应失效
    assert(!auth.validate(accessToken));

    // 测试登出
    assert(auth.signout("test", "secret"));
    // 刷新后的令牌也应失效
    assert(!auth.validate(newAccess));

    // hasJoined 测试
    auto profile = auth.hasJoined("test", "dummy");
    assert(profile.has_value());
    assert(profile->name == "test");

    std::cout << "All tests passed!" << std::endl;
    return 0;
}