#pragma once
#include <string>

struct User {
    std::string id;         // UUID 无连字符
    std::string username;
    std::string passwordHash; // argon2 编码
};