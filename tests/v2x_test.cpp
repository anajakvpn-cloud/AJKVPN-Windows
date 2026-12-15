#include "../core/v2xhttp.cpp"
#include <cstdio>
using namespace ajk;
int main(int, char** argv){ Profile p; p.address="127.0.0.1"; p.port=atoi(argv[1]); p.path="/xh"; p.security="none";
 SockPtr s=openV2Xhttp(p); Bytes d(300000); for(size_t i=0;i<d.size();i++)d[i]=(uint8_t)(i*31);
 std::thread w([&]{ for(size_t o=0;o<d.size();o+=9000) s->writeAll(d.data()+o,std::min<size_t>(9000,d.size()-o)); });
 Bytes b(d.size()); bool ok=s->readFully(b.data(),b.size()); w.join(); s->close();
 printf("%s xhttp h1 stream-one echo\n", ok&&b==d?"ok  ":"FAIL"); return !(ok&&b==d);}
