// Linux: python3 tests/mock_server.py 18080 & (an HTTP server with /big on 18999) & ./switch_test "ajk://test-secret@127.0.0.1:18080?type=ws&security=none&path=%2Fajk" 18999
// Server switch stress: open downloads through proxy A, tear A down while they run, start B on the same port at once.
#include "../core/localproxy.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>
using namespace ajk;
static int dialProxy(int port, int bport) {
    int s = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(0x7f000001);
    if (connect(s, (sockaddr*)&a, sizeof a)) { close(s); return -1; }
    char req[256]; int n = snprintf(req, sizeof req, "GET http://127.0.0.1:%d/big HTTP/1.1\r\nHost: x\r\n\r\n", bport);
    send(s, req, n, 0); return s;
}
int main(int argc, char** argv) {
    int bport = atoi(argv[2]); const int port = 19555;
    Profile p = Profile::parse(argv[1]);
    for (int round = 0; round < 25; round++) {
        auto cl = std::make_shared<Client>(p);
        auto lp = std::make_shared<LocalProxy>(); std::string err;
        bool ok = lp->start(cl, port, err);
        for (int i = 0; !ok && i < 30; i++) { usleep(100000); ok = lp->start(cl, port, err); }
        if (!ok) { printf("round %d: start failed: %s\n", round, err.c_str()); return 1; }
        std::vector<int> socks;
        for (int i = 0; i < 12; i++) { int s = dialProxy(port, bport); if (s >= 0) socks.push_back(s); }
        // read a little from each (transfers in flight), then switch
        for (int s : socks) { char b[4096]; recv(s, b, sizeof b, 0); }
        std::thread([lp]() mutable { lp->stop(); lp.reset(); }).detach();   // background teardown, as in the app
        lp.reset(); cl.reset();
        // the apps keep reading for a while after the switch (as browsers do)
        if (round % 5 == 0)       // every 5th switch: the downloads run to their end (connections finish after the switch)
            for (int s : socks) { timeval tv{3, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); char b[65536]; while (recv(s, b, sizeof b, 0) > 0) {} }
        else for (int k = 0; k < 3; k++) for (int s : socks) { char b[8192]; recv(s, b, sizeof b, MSG_DONTWAIT); usleep(2000); }
        for (int s : socks) close(s);
    }
    // final: a full download works through a fresh proxy on the same port
    auto cl = std::make_shared<Client>(p); auto lp = std::make_shared<LocalProxy>(); std::string err;
    bool ok = lp->start(cl, port, err);
    for (int i = 0; !ok && i < 30; i++) { usleep(100000); ok = lp->start(cl, port, err); }
    int s = dialProxy(port, bport); long total = 0; char b[65536]; int n;
    while ((n = recv(s, b, sizeof b, 0)) > 0) { total += n; if (total > 3000000) break; }
    printf("final download %ld bytes\n", total); lp->stop();
    usleep(500000);
    return total > 3000000 ? 0 : 1;
}
