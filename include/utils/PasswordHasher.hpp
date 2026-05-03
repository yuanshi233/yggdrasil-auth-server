#pragma once
#include <string>

class PasswordHasher {
public:
    // 返回 PBKDF2-SHA256 哈希字符串，格式：迭代次数$盐(十六进制)$哈希(十六进制)
    static std::string hashPassword(const std::string& password);
    // 验证密码是否匹配
    static bool verifyPassword(const std::string& password, const std::string& encoded);
};