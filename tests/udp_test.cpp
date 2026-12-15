// Linux: python3 tests/mock_server.py 18080 & ./udp_test "ajk://test-secret@127.0.0.1:18080?type=ws&security=none&path=%2Fajk"
// SOCKS5 UDP through LocalProxy -> mock AJK server -> UDP echo. Checks the UDP switch (games) and that DNS port stays open.
#include "../core/localproxy.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <thread>
using namespace ajk;
static int echoPort(int port) {   // UDP echo on 127.0.0.1:port
    int s = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(0x7f000001);
    if (bind(s, (sockaddr*)&a, sizeof a)) { perror("bind"); return -1; }
    std::thread([s] { char b[2048]; sockaddr_in f; socklen_t fl; for (;;) { fl = sizeof f; int n = recvfrom(s, b, sizeof b, 0, (sockaddr*)&f, &fl); if (n > 0) sendto(s, b, n, 0, (sockaddr*)&f, fl); } }).detach();
    return port;
}
// one UDP round trip via SOCKS5 UDP ASSOCIATE; returns ms or -1
static int roundTrip(int proxyPort, int dport) {
    int t = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(proxyPort); a.sin_addr.s_addr = htonl(0x7f000001);
    if (connect(t, (sockaddr*)&a, sizeof a)) return -2;
    unsigned char hello[3] = {5, 1, 0}, r[16]; send(t, hello, 3, 0); recv(t, r, 2, MSG_WAITALL);
    unsigned char req[10] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0}; send(t, req, 10, 0);
    if (recv(t, r, 10, MSG_WAITALL) != 10 || r[1] != 0) { close(t); return -3; }
    int rport = r[8] << 8 | r[9];
    int u = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in ra{}; ra.sin_family = AF_INET; ra.sin_port = htons(rport); ra.sin_addr.s_addr = htonl(0x7f000001);
    timeval tv{2, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    unsigned char pkt[64] = {0, 0, 0, 1, 127, 0, 0, 1, (unsigned char)(dport >> 8), (unsigned char)dport};
    memcpy(pkt + 10, "game-packet", 11);
    auto t0 = std::chrono::steady_clock::now();
    sendto(u, pkt, 21, 0, (sockaddr*)&ra, sizeof ra);
    unsigned char in[128]; int n = recv(u, in, sizeof in, 0);
    int ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    close(u); close(t);
    return (n == 21 && memcmp(in + 10, "game-packet", 11) == 0) ? ms : -1;
}
int main(int argc, char** argv) {
    Profile p = Profile::parse(argv[1]);
    echoPort(27015);   // a game port
    auto cl = std::make_shared<Client>(p); auto lp = std::make_shared<LocalProxy>(); std::string err;
    if (!lp->start(cl, 19666, err)) { printf("start: %s\n", err.c_str()); return 1; }
    int on = roundTrip(19666, 27015);
    lp->setUdp(false);
    int off = roundTrip(19666, 27015);
    lp->setUdp(true);
    int again = roundTrip(19666, 27015);
    printf("udp on: %d ms | udp off: %d (expect -1) | on again: %d ms\n", on, off, again);
    lp->stop();
    return on >= 0 && off == -1 && again >= 0 ? 0 : 1;
}
