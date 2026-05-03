#include <cassert>
#include <iostream>
#include "services/AuthServiceImpl.hpp"
#include "utils/TokenManager.hpp"
#include "utils/PasswordHasher.hpp"
#include "utils/UUIDHelper.hpp"
#include "models/User.hpp"

int main() {
    auto tokenMgr = std::make_unique<TokenManager>(120, 5);
    AuthServiceImpl auth(std::move(tokenMgr));

    User u;
    u.username = "test";
    u.passwordHash = PasswordHasher::hashPassword("secret");
    u.id = UUIDHelper::generateUUID();
    auth.addUser(u);

    auto resp = auth.authenticate("test", "secret");
    assert(resp.has_value());
    assert(resp->username == "test");
    std::string accessToken = resp->accessToken;
    std::string clientToken = resp->clientToken;
    std::cout << "Authenticate success, token: " << accessToken << std::endl;

    assert(auth.validate(accessToken));

    auto refreshResp = auth.refresh(accessToken, clientToken);
    assert(refreshResp.has_value());
    std::string newAccess = refreshResp->accessToken;
    assert(auth.validate(newAccess));
    assert(!auth.validate(accessToken));

    assert(auth.signout("test", "secret"));
    assert(!auth.validate(newAccess));

    auto profile = auth.hasJoined("test", "dummy");
    assert(profile.has_value());
    assert(profile->name == "test");

    std::cout << "All tests passed!" << std::endl;
    return 0;
}