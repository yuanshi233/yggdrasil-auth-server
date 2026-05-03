#include "utils/KeyGenerator.hpp"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <memory>
#include <stdexcept>
#include <iostream>

KeyGenerator::KeyGenerator() : rsa_key_(nullptr) {
    std::cout << "[DEBUG] Starting RSA key generation (2048 bits)..." << std::endl;
    
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) throw std::runtime_error("EVP_PKEY_CTX_new_id failed");

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("EVP_PKEY_keygen_init failed");
    }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("EVP_PKEY_CTX_set_rsa_keygen_bits failed");
    }
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("EVP_PKEY_keygen failed");
    }
    EVP_PKEY_CTX_free(ctx);
    rsa_key_ = pkey;
    
    std::cout << "[DEBUG] RSA key pair generated successfully!" << std::endl;

    // 导出公钥 PEM
    {
        BIO* bio = BIO_new(BIO_s_mem());
        if (!bio) throw std::runtime_error("BIO_new failed");
        if (!PEM_write_bio_PUBKEY(bio, pkey)) {
            BIO_free(bio);
            throw std::runtime_error("PEM_write_bio_PUBKEY failed");
        }
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        pub_pem_.assign(data, len);
        BIO_free(bio);
        std::cout << "[DEBUG] Public key exported (PEM, " << len << " bytes)" << std::endl;
    }

    // 导出私钥 PEM
    {
        BIO* bio = BIO_new(BIO_s_mem());
        if (!bio) throw std::runtime_error("BIO_new failed");
        if (!PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr)) {
            BIO_free(bio);
            throw std::runtime_error("PEM_write_bio_PrivateKey failed");
        }
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        pri_pem_.assign(data, len);
        BIO_free(bio);
        std::cout << "[DEBUG] Private key exported (PEM, " << len << " bytes)" << std::endl;
    }
}

KeyGenerator::~KeyGenerator() {
    if (rsa_key_) {
        EVP_PKEY_free(static_cast<EVP_PKEY*>(rsa_key_));
        std::cout << "[DEBUG] RSA key freed from memory" << std::endl;
    }
}

std::string KeyGenerator::getPublicKeyPEM() const {
    return pub_pem_;
}

std::string KeyGenerator::getPrivateKeyPEM() const {
    return pri_pem_;
}