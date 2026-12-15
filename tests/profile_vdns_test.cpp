#include "../core/profile.h"
#include <cstdio>
using namespace ajk;
int main(){ int f=0;
 auto t=[&](bool ok,const char*n){printf("%s %s\n",ok?"ok  ":"FAIL",n); if(!ok)f++;};
 std::string k(64,'a');
 Profile p=Profile::parse("ajk://s@1.2.3.4?type=vdns&host=t.example.com&pubkey="+k+"&resolver=tls%3A%2F%2F1.1.1.1&dns_type=NULL#V");
 t(p.type=="vaydns"&&p.port==53&&p.dnsType=="null"&&p.resolver=="tls://1.1.1.1:853","vdns link parse");
 Profile q=Profile::parse(p.toLink()); t(q.pubkey==k&&q.dnsType=="null"&&q.vayTargetHost()=="1.1.1.1","vdns roundtrip + target host");
 bool th=false; try{Profile::parse("ajk://s@1.2.3.4?type=vdns&host=t.example.com&pubkey=zz");}catch(LinkError&){th=true;} t(th,"bad pubkey rejected");
 Profile v=Profile::parse("vless://11111111-2222-3333-4444-555555555555@h.com:443?type=xhttp&security=tls&sni=h.com&path=%2Fx&flow=xtls-rprx-vision#n");
 t(v.net=="xhttp"&&v.unsupportedReason().empty()&&v.hostHeader()=="h.com","vless xhttp + flow ignored");
 Profile d=Profile::parse("ajk://s@1.1.1.1?type=dns&host=t.e.com&resolver=8.8.8.8#d"); t(d.resolver=="8.8.8.8:53","dns resolver normalised");
 Profile w=Profile::parse("ajk://s@h.com:443?type=xhttp&security=tls&sni=cdn.example.com#x"); t(w.host=="cdn.example.com","tls: host filled from sni");
 Profile w2=Profile::parse("vless://11111111-2222-3333-4444-555555555555@h.com:443?type=ws&security=tls&sni=a.b.com#n"); t(w2.host=="a.b.com","vless tls: host from sni");
 Profile w3=Profile::parse("ajk://s@h.com:80?type=ws&sni=a.b.com#x"); t(w3.host.empty(),"no tls: host untouched");
 for(const char* ty:{"ws","xhttp","grpc","httpupgrade"}){ Profile a=Profile::parse(std::string("ajk://s@h.com:443?type=")+ty+"&security=tls&host=x.y.com#a"); t(a.sni=="x.y.com"&&a.host=="x.y.com",ty);}
 printf(f?"FAILED\n":"ALL OK\n"); return f; }
