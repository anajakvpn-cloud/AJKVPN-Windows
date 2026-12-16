// Linux: a long game session in fast motion. go run tests/h2_limit_server.go 9443 1000 &
//   ./game_test "ajk://<uuid>@127.0.0.1:9443?type=v2ray&proto=vless&net=xhttp&security=tls&insecure=1&path=%2Fx" 6000 400
//   "local" as 4th argument: the game server is a UDP echo here (for mock_server.py / xhttp_limit_front.py).
// Sends N game packets (numbered) at PPS through LocalProxy's SOCKS5 UDP relay on ONE flow; every one must come back,
// all from the same server session.
#include "localproxy.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <thread>
using namespace ajk;
using Clock = std::chrono::steady_clock;
static long long us() { return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch()).count(); }
int main(int argc, char** argv) {
    if (argc < 4) return 2;
    const int N = atoi(argv[2]), PPS = atoi(argv[3]);
    const bool local = argc > 4;
    if (local) std::thread([] {                                  // echo; the last 4 bytes = the source port it sees
        int s = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(0xF001); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(s, (sockaddr*)&a, sizeof a)) { perror("bind"); exit(1); }
        unsigned char b[2048]; sockaddr_in f; socklen_t l; long n;
        while (l = sizeof f, (n = recvfrom(s, b, sizeof b, 0, (sockaddr*)&f, &l)) > 3) { unsigned p = f.sin_port; memcpy(b + n - 4, &p, 4); sendto(s, b, n, 0, (sockaddr*)&f, l); }
    }).detach();
    auto lp = std::make_shared<LocalProxy>(); std::string err; std::atomic<int> errors{0};
    lp->onError = [&](const std::string& e) { if (errors++ < 3) printf("flow error: %s\n", e.c_str()); };
    lp->setAllowQuic(true);
    if (!lp->start(std::make_shared<Client>(Profile::parse(argv[1])), 0, err)) { printf("%s\n", err.c_str()); return 1; }
    int t = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(lp->port()); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(t, (sockaddr*)&a, sizeof a)) return 1;
    unsigned char hi[] = {5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, r[12];
    send(t, hi, sizeof hi, 0); recv(t, r, 12, MSG_WAITALL);
    int u = socket(AF_INET, SOCK_DGRAM, 0); memcpy(&a.sin_port, r + 10, 2); connect(u, (sockaddr*)&a, sizeof a);
    timeval tv{3, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    std::set<int> got; std::set<unsigned> sessions; long long worst = 0, sum = 0;
    std::thread rx([&] {
        unsigned char b[2048]; long n;
        while ((int)got.size() < N && (n = recv(u, b, sizeof b, 0)) > 0) {
            int id; long long at; memcpy(&id, b + 10, 4); memcpy(&at, b + 14, 8);
            long long d = us() - at; if (id > 60) { worst = std::max(worst, d); sum += d; } got.insert(id);
            unsigned sn; memcpy(&sn, b + n - 4, 4); sessions.insert(sn);
        }
    });
    auto next = Clock::now();
    for (int i = 0; i < N; i++) {
        unsigned char b[210] = {0, 0, 0, 1, 128, 116, 1, 2, 0xF0, 0x01}; long long at = us();   // 128.116.1.2:61441
        if (local) { b[4] = 127; b[5] = b[6] = 0; b[7] = 1; }
        memcpy(b + 10, &i, 4); memcpy(b + 14, &at, 8); send(u, b, sizeof b, 0);
        next += std::chrono::microseconds(1000000 / PPS); std::this_thread::sleep_until(next);
    }
    rx.join();
    // a new tunnel session = another UDP source port at the game server = the game is disconnected (Roblox error 277)
    printf("sent %d, came back %zu, sessions seen by the game server %zu, flow errors %d, average %.1f ms, worst %.1f ms\n", N, got.size(), sessions.size(), errors.load(), got.size() > 61 ? sum / 1000.0 / (got.size() - 61) : 0, worst / 1000.0);
    bool ok = (int)got.size() == N && sessions.size() == 1 && !errors;
    close(u); close(t); lp->stop(); puts(ok ? "PASS" : "FAIL");
    fflush(stdout); _exit(ok ? 0 : 1);      // no OpenSSL atexit cleanup under connection threads that are still ending
}
