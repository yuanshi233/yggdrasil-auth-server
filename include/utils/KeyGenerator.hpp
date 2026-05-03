#pragma once
#include <string>

class KeyGenerator {
public:
    KeyGenerator();
    ~KeyGenerator();

    // 获取 PEM 格式公钥
    std::string getPublicKeyPEM() const;
    // 获取 PEM 格式私钥
    std::string getPrivateKeyPEM() const;

private:
    void* rsa_key_;  //EVP_PKEY*
    std::string pub_pem_;
    std::string pri_pem_;
};