#pragma once
#include <string>

class PasswordHasher {
public:
    // 返回 PBKDF2-SHA256 哈希字符串
    static std::string hashPassword(const std::string& password);
    // 验证密码是否匹配
    static bool verifyPassword(const std::string& password, const std::string& encoded);
};