// Tiny command-line front end (used by the integration tests): ajk_cli <link> [--port N] [--probe host port] [--parse]
#include "../core/localproxy.h"
#include <cstdio>
#include <cstring>
#include <iostream>
using namespace ajk;
int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: ajk_cli <ajk-link> [--port N] [--probe host port] [--parse]\n"); return 2; }
    try {
        Profile p = Profile::parse(argv[1]);
        if (argc > 2 && !strcmp(argv[2], "--parse")) {
            std::printf("%s|%s|%d|%s|%s|%s|%s\n%s\n%s\n", p.name.c_str(), p.address.c_str(), p.port, p.type.c_str(), p.security.c_str(), p.proxy.c_str(), p.uid().c_str(), p.toLink(false).c_str(), p.toLink(true).c_str());
            return 0;
        }
        auto cl = std::make_shared<Client>(p);
        if (argc > 4 && !strcmp(argv[2], "--probe")) { std::printf("probe ok %ld ms\n", cl->probe(argv[3], atoi(argv[4]), 8000)); return 0; }
        int port = 0; if (argc > 3 && !strcmp(argv[2], "--port")) port = atoi(argv[3]);
        LocalProxy lp; std::string err;
        lp.onError = [](const std::string& e) { std::fprintf(stderr, "flow error: %s\n", e.c_str()); };
        if (!lp.start(cl, port, err)) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
        std::printf("LISTEN %d\n", lp.port()); std::fflush(stdout);
        std::string line; std::getline(std::cin, line);       // run until stdin closes
        lp.stop();
        std::printf("bytes up=%llu down=%llu\n", (unsigned long long)lp.bytesUp(), (unsigned long long)lp.bytesDown());
    } catch (const std::exception& e) { std::fprintf(stderr, "error: %s\n", e.what()); return 1; }
    return 0;
}
