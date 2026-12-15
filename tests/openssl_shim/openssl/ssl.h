// TEST-ONLY declarations (the sandbox has libssl.so.3 but no headers). Real builds use the real OpenSSL headers.
#pragma once
extern "C" {
typedef struct ssl_st SSL; typedef struct ssl_ctx_st SSL_CTX; typedef struct ssl_method_st SSL_METHOD;
typedef struct x509_store_st X509_STORE; typedef struct x509_vp_st X509_VERIFY_PARAM;
const SSL_METHOD* TLS_client_method(void);
SSL_CTX* SSL_CTX_new(const SSL_METHOD*); void SSL_CTX_free(SSL_CTX*);
long SSL_CTX_ctrl(SSL_CTX*, int, long, void*); long SSL_ctrl(SSL*, int, long, void*);
void SSL_CTX_set_verify(SSL_CTX*, int, void*); int SSL_CTX_set_default_verify_paths(SSL_CTX*);
X509_STORE* SSL_CTX_get_cert_store(const SSL_CTX*);
SSL* SSL_new(SSL_CTX*); void SSL_free(SSL*); int SSL_set_fd(SSL*, int);
int SSL_set1_host(SSL*, const char*); X509_VERIFY_PARAM* SSL_get0_param(SSL*);
int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM*, const char*);
int SSL_connect(SSL*); int SSL_read(SSL*, void*, int); int SSL_write(SSL*, const void*, int); int SSL_get_error(const SSL*, int);
unsigned long ERR_get_error(void); void ERR_error_string_n(unsigned long, char*, unsigned long);
}
#define TLS1_2_VERSION 0x0303
#define SSL_VERIFY_NONE 0
#define SSL_VERIFY_PEER 1
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_SYSCALL 5
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_CTX_set_min_proto_version(ctx, v) SSL_CTX_ctrl(ctx, 123, v, nullptr)
#define SSL_set_tlsext_host_name(s, n) SSL_ctrl(s, 55, 0, (void*)(n))
extern "C" int X509_STORE_add_cert(X509_STORE*, void*);
