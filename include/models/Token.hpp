#pragma once
#include <string>
#include <chrono>

struct Token {
    std::string accessToken;
    std::string clientToken;
    std::string userId;
    std::chrono::steady_clock::time_point createdAt;
};