#include "controllers/AuthController.hpp"
#include "httplib.h"
#include "nlohmann/json.hpp"

using json = nlohmann::json;

AuthController::AuthController(std::shared_ptr<IAuthService> authService, std::string publicKeyPEM)
    : authService_(std::move(authService)), publicKeyPEM_(std::move(publicKeyPEM)) {}

void AuthController::registerRoutes(httplib::Server& server) {

    // ===== 简单的请求日志中间件 =====
    server.set_logger([](const httplib::Request& req, const httplib::Response& res) {
        auto now = std::chrono::system_clock::now();
        auto time = std::chrono::system_clock::to_time_t(now);
        char timeStr[32];
        std::strftime(timeStr, sizeof(timeStr), "%Y-%m-%d %H:%M:%S", std::localtime(&time));
        
        std::cout << "[" << timeStr << "] "
                  << req.method << " " << req.path
                  << " -> " << res.status;
        
        if (res.status >= 400) {
            std::cout << " [ERROR]";
        } else if (res.status == 204) {
            std::cout << " [OK]";
        }
        std::cout << std::endl;
    });
    

    // ===== Yggdrasil 根路径（元数据）=====
    server.Get("/", [this](const httplib::Request& req, httplib::Response& res) {
    json meta = {
        {"meta", {
            {"serverName", "Yggdrasil Auth Server"},
            {"implementationName", "Custom Yggdrasil"},
            {"implementationVersion", "1.0.0"}
        }},
        {"skinDomains", json::array()},
        {"signaturePublickey", publicKeyPEM_}
    };
    res.set_content(meta.dump(), "application/json");
});

    // ===== POST /authserver/authenticate =====
    server.Post("/authserver/authenticate", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string username = body["username"];
            std::string password = body["password"];
            std::string clientToken = body.value("clientToken", "");

            auto result = authService_->authenticate(username, password, clientToken);
            if (result) {
                json resp;
                resp["accessToken"] = result->accessToken;
                resp["clientToken"] = result->clientToken;

                // 创建默认角色（用户名即角色名，uuid 用用户 uuid）
                json profile = {
                    {"id", result->userId},
                    {"name", result->username}};

                resp["availableProfiles"] = json::array({profile});  // 必须有至少一个角色
                resp["selectedProfile"] = profile;                   // 默认选中该角色

                resp["user"] = {
                    {"id", result->userId},
                    {"username", result->username},
                    {"properties", json::array()}};

                res.set_content(resp.dump(), "application/json");
            } else {
                res.status = 403;
                json err = {{"error", "ForbiddenOperationException"}, {"errorMessage", "Invalid credentials. Please check your username and password."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (const std::exception& e) {
            res.status = 400;
            json err = {{"error", "BadRequestException"}, {"errorMessage", e.what()}};
            res.set_content(err.dump(), "application/json");
        }
    });

    // ===== POST /authserver/refresh =====
    server.Post("/authserver/refresh", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string accessToken = body["accessToken"];
            std::string clientToken = body.value("clientToken", "");

            auto result = authService_->refresh(accessToken, clientToken);
            if (result) {
                json resp;
                resp["accessToken"] = result->accessToken;
                resp["clientToken"] = result->clientToken;
                resp["selectedProfile"] = {
                    {"id", result->userId},
                    {"name", result->username}};
                resp["user"] = {
                    {"id", result->userId},
                    {"username", result->username},
                    {"properties", json::array()}};
                res.set_content(resp.dump(), "application/json");
            } else {
                res.status = 403;
                json err = {{"error", "ForbiddenOperationException"}, {"errorMessage", "Invalid token."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (const std::exception& e) {
            res.status = 400;
            json err = {{"error", "BadRequestException"}, {"errorMessage", e.what()}};
            res.set_content(err.dump(), "application/json");
        }
    });

    // ===== POST /authserver/validate =====
    server.Post("/authserver/validate", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string accessToken = body["accessToken"];
            if (authService_->validate(accessToken)) {
                res.status = 204;
            } else {
                res.status = 403;
                json err = {{"error", "ForbiddenOperationException"}, {"errorMessage", "Invalid token."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (...) {
            res.status = 403;
            json err = {{"error", "ForbiddenOperationException"}, {"errorMessage", "Access token required."}};
            res.set_content(err.dump(), "application/json");
        }
    });

    // ===== POST /authserver/invalidate =====
    server.Post("/authserver/invalidate", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string accessToken = body["accessToken"];
            authService_->invalidate(accessToken);
            res.status = 204;
        } catch (...) {
            res.status = 204;
        }
    });

    // ===== POST /authserver/signout =====
    server.Post("/authserver/signout", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string username = body["username"];
            std::string password = body["password"];
            if (authService_->signout(username, password)) {
                res.status = 204;
            } else {
                res.status = 403;
                json err = {{"error", "ForbiddenOperationException"}, {"errorMessage", "Invalid credentials."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (...) {
            res.status = 400;
        }
    });

    // ===== GET /sessionserver/session/minecraft/hasJoined =====
    server.Get("/sessionserver/session/minecraft/hasJoined", [this](const httplib::Request& req, httplib::Response& res) {
        std::string username = req.get_param_value("username");
        std::string serverId = req.get_param_value("serverId");
        auto profile = authService_->hasJoined(username, serverId);
        if (profile) {
            json resp;
            resp["id"] = profile->id;
            resp["name"] = profile->name;
            resp["properties"] = json::array();
            res.set_content(resp.dump(), "application/json");
        } else {
            res.status = 204;
        }
    });

    // ===== GET /sessionserver/session/minecraft/profile/:uuid =====
    server.Get(R"(/sessionserver/session/minecraft/profile/([a-f0-9]{32}))", [this](const httplib::Request& req, httplib::Response& res) {
        std::string uuid = req.matches[1];
        // 简化处理：返回固定 profile
        json resp;
        resp["id"] = uuid;
        resp["name"] = "test";
        resp["properties"] = json::array();
        res.set_content(resp.dump(), "application/json");
    });

    // ===== POST /authserver/register =====
    server.Post("/authserver/register", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string username = body["username"];
            std::string password = body["password"];
            std::string clientToken = body.value("clientToken", "");

            auto result = authService_->registerUser(username, password, clientToken);
            if (result) {
                json resp;
                resp["accessToken"] = result->accessToken;
                resp["clientToken"] = result->clientToken;

                json profile = {
                    {"id", result->userId},
                    {"name", result->username}};
                resp["availableProfiles"] = json::array({profile});
                resp["selectedProfile"] = profile;
                resp["user"] = {
                    {"id", result->userId},
                    {"username", result->username},
                    {"properties", json::array()}};
                res.status = 201;
                res.set_content(resp.dump(), "application/json");
            } else {
                res.status = 409;
                json err = {{"error", "ConflictException"}, {"errorMessage", "Username already exists."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (const std::exception& e) {
            res.status = 400;
            json err = {{"error", "BadRequestException"}, {"errorMessage", e.what()}};
            res.set_content(err.dump(), "application/json");
        }
    });

    // 也兼容旧路径
    // 兼容旧路径 /api/register
    server.Post("/api/register", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string username = body["username"];
            std::string password = body["password"];
            std::string clientToken = body.value("clientToken", "");

            auto result = authService_->registerUser(username, password, clientToken);
            if (result) {
                json resp;
                resp["accessToken"] = result->accessToken;
                resp["clientToken"] = result->clientToken;
                resp["availableProfiles"] = json::array();
                resp["selectedProfile"] = {
                    {"id", result->userId},
                    {"name", result->username}};
                resp["user"] = {
                    {"id", result->userId},
                    {"username", result->username},
                    {"properties", json::array()}};
                res.status = 201;
                res.set_content(resp.dump(), "application/json");
            } else {
                res.status = 409;
                json err = {{"error", "ConflictException"}, {"errorMessage", "Username already exists."}};
                res.set_content(err.dump(), "application/json");
            }
        } catch (const std::exception& e) {
            res.status = 400;
            json err = {{"error", "BadRequestException"}, {"errorMessage", e.what()}};
            res.set_content(err.dump(), "application/json");
        }
    });
}