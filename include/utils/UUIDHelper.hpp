#pragma once
#include <string>

class UUIDHelper {
public:
    // 生成无连字符的 UUID (v4)，完全符合 Mojang 规范
    static std::string generateUUID();
};