#pragma once
#include <string>

class KeyGenerator {
public:
    KeyGenerator();
    ~KeyGenerator();

    // 获取 PEM 格式公钥（含头尾及 \n 换行）
    std::string getPublicKeyPEM() const;
    // 获取 PEM 格式私钥（以备后用）
    std::string getPrivateKeyPEM() const;

private:
    void* rsa_key_;  // 实际为 EVP_PKEY*，为避免头文件污染使用 void*
    std::string pub_pem_;
    std::string pri_pem_;
};