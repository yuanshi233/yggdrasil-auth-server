#pragma once
#include <string>
#include <chrono>

struct Token {
    std::string accessToken;
    std::string clientToken;
    std::string userId;
    std::chrono::steady_clock::time_point createdAt;
    // 也可存过期时刻或有效期分钟数
};