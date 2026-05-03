#pragma once
#include <memory>
#include "services/IAuthService.hpp"

namespace httplib {
    class Server;
}

class AuthController {
public:
    explicit AuthController(std::shared_ptr<IAuthService> authService, std::string publicKeyPEM);
    void registerRoutes(httplib::Server& server);

private:
    std::shared_ptr<IAuthService> authService_;
    std::string publicKeyPEM_;
};