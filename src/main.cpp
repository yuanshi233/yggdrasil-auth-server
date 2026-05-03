#include <iostream>
#include <fstream>
#include <memory>
#include <chrono>
#include <ctime>
#include "controllers/AuthController.hpp"
#include "services/AuthServiceImpl.hpp"
#include "utils/TokenManager.hpp"
#include "utils/PasswordHasher.hpp"
#include "utils/UUIDHelper.hpp"
#include "utils/KeyGenerator.hpp"
#include "models/User.hpp"
#include "nlohmann/json.hpp"
#include "httplib.h"

using json = nlohmann::json;

struct Config {
    std::string host;
    int port;
    bool ssl;
    std::string certFile;
    std::string keyFile;
    unsigned tokenExpire;
    unsigned sessionExpire;
    std::string defaultUsername;
    std::string defaultPassword;
};

Config loadConfig(const std::string& path) {
    std::cout << "[INFO] Loading config from: " << path << std::endl;
    std::ifstream f(path);
    if (!f.is_open()) {
        throw std::runtime_error("Cannot open config.json: " + path);
    }
    json j;
    f >> j;
    Config cfg;
    cfg.host = j["server"]["host"];
    cfg.port = j["server"]["port"];
    cfg.ssl = j["server"]["ssl"];
    cfg.certFile = j["server"]["cert_file"];
    cfg.keyFile = j["server"]["key_file"];
    cfg.tokenExpire = j["server"]["token_expire_minutes"];
    cfg.sessionExpire = j["server"]["session_expire_minutes"];
    cfg.defaultUsername = j["default_user"]["username"];
    cfg.defaultPassword = j["default_user"]["password"];
    
    std::cout << "[INFO] Config loaded successfully" << std::endl;
    std::cout << "[INFO]   Server: " << cfg.host << ":" << cfg.port 
              << (cfg.ssl ? " (HTTPS)" : " (HTTP)") << std::endl;
    std::cout << "[INFO]   Token expire: " << cfg.tokenExpire << " min" << std::endl;
    std::cout << "[INFO]   Default user: " << cfg.defaultUsername << std::endl;
    
    return cfg;
}

int main() {
    auto startTime = std::chrono::system_clock::now();
    
    try {
        std::cout << "========================================" << std::endl;
        std::cout << "  Yggdrasil Auth Server for Minecraft  " << std::endl;
        std::cout << "  Version: 1.0.0                       " << std::endl;
        std::cout << "========================================" << std::endl;
        std::cout << std::endl;
        
        // 加载配置
        Config cfg = loadConfig("config/config.json");
        std::cout << std::endl;
        
        // 生成密钥对
        std::cout << "[STEP 1/4] Generating signing key pair..." << std::endl;
        KeyGenerator keyGen;
        std::string pubKey = keyGen.getPublicKeyPEM();
        std::cout << "[STEP 1/4] Key pair generated" << std::endl;
        std::cout << std::endl;
        
        // 初始化 TokenManager
        std::cout << "[STEP 2/4] Initializing TokenManager..." << std::endl;
        auto tokenMgr = std::make_unique<TokenManager>(cfg.tokenExpire, cfg.sessionExpire);
        std::cout << "[STEP 2/4] TokenManager initialized (expire: " 
                  << cfg.tokenExpire << " min, session: " << cfg.sessionExpire << " min)" << std::endl;
        std::cout << std::endl;
        
        // 初始化 Service
        std::cout << "[STEP 3/4] Initializing AuthService..." << std::endl;
        auto authService = std::make_shared<AuthServiceImpl>(std::move(tokenMgr));
        
        // 添加默认用户
        User defaultUser;
        defaultUser.username = cfg.defaultUsername;
        defaultUser.passwordHash = PasswordHasher::hashPassword(cfg.defaultPassword);
        defaultUser.id = UUIDHelper::generateUUID();
        authService->addUser(defaultUser);
        
        std::cout << "[STEP 3/4] AuthService initialized" << std::endl;
        std::cout << "[STEP 3/4]   Default account: " << defaultUser.username 
                  << " / " << cfg.defaultPassword << std::endl;
        std::cout << "[STEP 3/4]   User UUID: " << defaultUser.id << std::endl;
        std::cout << std::endl;
        
        // 创建 Controller
        std::cout << "[STEP 4/4] Starting HTTP server..." << std::endl;
        AuthController controller(authService, pubKey);
        
        if (cfg.ssl) {
            std::cout << "[INFO] SSL mode enabled, checking certificates..." << std::endl;
            std::ifstream certTest(cfg.certFile);
            std::ifstream keyTest(cfg.keyFile);
            if (!certTest.good() || !keyTest.good()) {
                std::cerr << "[ERROR] SSL certificate or key file missing!" << std::endl;
                std::cerr << "[ERROR]   Cert: " << cfg.certFile << std::endl;
                std::cerr << "[ERROR]   Key:  " << cfg.keyFile << std::endl;
                return 2;
            }
            std::cout << "[INFO] Certificates found" << std::endl;
            
            httplib::SSLServer svr(cfg.certFile.c_str(), cfg.keyFile.c_str());
            controller.registerRoutes(svr);
            
            auto endTime = std::chrono::system_clock::now();
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime).count();
            
            std::cout << std::endl;
            std::cout << "========================================" << std::endl;
            std::cout << "  Server started in " << ms << "ms" << std::endl;
            std::cout << "  Listening on: https://" << cfg.host << ":" << cfg.port << std::endl;
            std::cout << "  API endpoint: https://" << cfg.host << ":" << cfg.port << "/" << std::endl;
            std::cout << "========================================" << std::endl;
            std::cout << std::endl;
            std::cout << "[READY] Waiting for connections... (Press Ctrl+C to stop)" << std::endl;
            
            if (!svr.listen(cfg.host.c_str(), cfg.port)) {
                std::cerr << "[ERROR] Failed to start HTTPS server!" << std::endl;
                std::cerr << "[ERROR] Port " << cfg.port << " may be in use or requires admin rights." << std::endl;
                return 3;
            }
        } else {
            httplib::Server svr;
            controller.registerRoutes(svr);
            
            auto endTime = std::chrono::system_clock::now();
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime).count();
            
            std::cout << std::endl;
            std::cout << "========================================" << std::endl;
            std::cout << "  Server started in " << ms << "ms" << std::endl;
            std::cout << "  Listening on: http://" << cfg.host << ":" << cfg.port << std::endl;
            std::cout << "  API endpoint: http://" << cfg.host << ":" << cfg.port << "/" << std::endl;
            std::cout << "  Register URL: http://" << cfg.host << ":" << cfg.port << "/authserver/register" << std::endl;
            std::cout << "========================================" << std::endl;
            std::cout << std::endl;
            std::cout << "  PCL2 / HMCL configuration:" << std::endl;
            std::cout << "    Auth Server: http://" << cfg.host << ":" << cfg.port << "/" << std::endl;
            std::cout << "    Register URL: http://" << cfg.host << ":" << cfg.port << "/authserver/register" << std::endl;
            std::cout << std::endl;
            std::cout << "  Test account:" << std::endl;
            std::cout << "    Username: " << cfg.defaultUsername << std::endl;
            std::cout << "    Password: " << cfg.defaultPassword << std::endl;
            std::cout << std::endl;
            std::cout << "[READY] Waiting for connections... (Press Ctrl+C to stop)" << std::endl;
            
            if (!svr.listen(cfg.host.c_str(), cfg.port)) {
                std::cerr << "[ERROR] Failed to start HTTP server!" << std::endl;
                std::cerr << "[ERROR] Port " << cfg.port << " may be in use." << std::endl;
                return 3;
            }
        }
    } catch (const std::exception& e) {
        std::cerr << std::endl;
        std::cerr << "========================================" << std::endl;
        std::cerr << "  FATAL ERROR" << std::endl;
        std::cerr << "========================================" << std::endl;
        std::cerr << "  " << e.what() << std::endl;
        std::cerr << "========================================" << std::endl;
        return 1;
    }
    return 0;
}