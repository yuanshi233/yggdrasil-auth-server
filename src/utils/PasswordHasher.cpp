#include "utils/PasswordHasher.hpp"
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <vector>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <cstring>

namespace {
    // 手动实现 PBKDF2（使用 HMAC‑SHA256），避免依赖已弃用的 PKCS5_PBKDF2_HMAC
    void pbkdf2_hmac_sha256(const char* pass, size_t passlen,
                            const unsigned char* salt, size_t saltlen,
                            unsigned int iterations,
                            unsigned char* out, size_t outlen) {
        std::vector<unsigned char> U(SHA256_DIGEST_LENGTH);
        std::vector<unsigned char> T(SHA256_DIGEST_LENGTH);
        unsigned int block = 1;
        size_t bytes_remaining = outlen;

        while (bytes_remaining > 0) {
            // 构造 salt + block (big‑endian)
            std::vector<unsigned char> salt_block(saltlen + 4);
            memcpy(salt_block.data(), salt, saltlen);
            salt_block[saltlen + 0] = (block >> 24) & 0xFF;
            salt_block[saltlen + 1] = (block >> 16) & 0xFF;
            salt_block[saltlen + 2] = (block >> 8) & 0xFF;
            salt_block[saltlen + 3] = block & 0xFF;

            // U1 = HMAC-SHA256(pass, salt || block)
            unsigned int len = SHA256_DIGEST_LENGTH;
            HMAC(EVP_sha256(), pass, passlen,
                 salt_block.data(), salt_block.size(),
                 U.data(), &len);
            memcpy(T.data(), U.data(), SHA256_DIGEST_LENGTH);

            // U2 … Uiterations
            for (unsigned int i = 1; i < iterations; ++i) {
                len = SHA256_DIGEST_LENGTH;
                HMAC(EVP_sha256(), pass, passlen, U.data(), SHA256_DIGEST_LENGTH, U.data(), &len);
                for (int j = 0; j < SHA256_DIGEST_LENGTH; ++j) {
                    T[j] ^= U[j];
                }
            }

            size_t copy_len = (bytes_remaining < SHA256_DIGEST_LENGTH) ? bytes_remaining : SHA256_DIGEST_LENGTH;
            memcpy(out, T.data(), copy_len);
            out += copy_len;
            bytes_remaining -= copy_len;
            ++block;
        }
    }

    std::string hex(const unsigned char* data, size_t len) {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (size_t i = 0; i < len; ++i)
            oss << std::setw(2) << static_cast<int>(data[i]);
        return oss.str();
    }

    std::vector<unsigned char> unhex(const std::string& hex) {
        std::vector<unsigned char> bytes;
        for (size_t i = 0; i < hex.length(); i += 2)
            bytes.push_back(static_cast<unsigned char>(std::stoul(hex.substr(i, 2), nullptr, 16)));
        return bytes;
    }
}

std::string PasswordHasher::hashPassword(const std::string& password) {
    constexpr unsigned int iterations = 10000;
    constexpr size_t keyLen = 32; // 256 bits

    unsigned char salt[16];
    if (1 != RAND_bytes(salt, sizeof(salt))) {
        throw std::runtime_error("Failed to generate random salt");
    }

    unsigned char derived[keyLen];
    pbkdf2_hmac_sha256(password.c_str(), password.length(),
                       salt, sizeof(salt),
                       iterations,
                       derived, keyLen);

    return std::to_string(iterations) + "$" + hex(salt, sizeof(salt)) + "$" + hex(derived, keyLen);
}

bool PasswordHasher::verifyPassword(const std::string& password, const std::string& encoded) {
    std::istringstream iss(encoded);
    std::string iterStr, saltHex, hashHex;
    if (!std::getline(iss, iterStr, '$') ||
        !std::getline(iss, saltHex, '$') ||
        !std::getline(iss, hashHex, '$')) {
        return false;
    }

    unsigned int iterations = std::stoul(iterStr);
    std::vector<unsigned char> salt = unhex(saltHex);
    std::vector<unsigned char> storedHash = unhex(hashHex);

    std::vector<unsigned char> derived(storedHash.size());
    pbkdf2_hmac_sha256(password.c_str(), password.length(),
                       salt.data(), salt.size(),
                       iterations,
                       derived.data(), derived.size());

    return derived == storedHash;
}