# AJKVPN for Windows (C++ / Qt 6)

Desktop port of the AJKVPN Android app: same `ajk://` links, same 13 themes, same server list / groups /
subscriptions / clipboard import, redesigned for a mouse-and-keyboard desktop (sidebar = the phone's drawer,
dialogs = the phone's bottom sheets, card grid, tray icon).

## What works in this version
| Feature | Status |
|---|---|
| WebSocket transport, plain and TLS (SNI, host, path, "allow invalid cert") | done, tested against a mock AJK server |
| HTTP proxy + payload injector (`[crlf]`, `[split]`, `[hostcdn]`, auto proxy `proxy=1`) | done, tested |
| Local SOCKS5 + HTTP/HTTPS proxy on 127.0.0.1 through the tunnel, Windows system proxy on/off | done (proxy part tested on Linux) |
| Link parse / share / duplicate, subscriptions (plain + base64), hourly update, expiry, groups, undo | done |
| Latency test, connect / switch live, tray, start with Windows, single instance, `ajk://` handler | done |
| **XHTTP** transport (plain and TLS, GET downlink + sequenced POST uplink) | done, tested against the real Python AJK server |
| **AJKDNS / AJKDNS2** transports (reliable TCP-over-DNS on UDP, TXT and DNSKEY records, optional custom resolver for AJKDNS) | done, tested against the real Python AJK server incl. 5 % packet loss + reordering |
| **VDNS** (VayDNS: KCP + Noise_NK + smux over DNS) | done in 1.3.0: UDP, DoT (`tls://`) and DoH (`https://`) resolvers, record types txt / null / cname / ns / mx / srv / a / aaaa / caa, one shared tunnel with a smux stream per connection. Tested against an in-process server (`tests/vay_test.cpp`: Noise vector from the phone, 5 % loss, 3 MB bulk) |
| **V2RAY** VLESS / VMess over TCP, WS, gRPC, HTTPUPGRADE and **XHTTP** | done in 1.3.0 (XHTTP: HTTP/2 packet-up with TLS, HTTP/1.1 stream-one without). HTTP/1.1 path tested; the HTTP/2 + TLS path was not compiled against OpenSSL here |
| SOCKS5 upstream | not yet (shown as "not supported"; not offered in the transport list) |
| Locked links `ajk://L2.` (encrypted to this PC) and `ajk://L1.` (built-in / your own key), `&uuid=` device binding | done, same formats as the phone; tested against an independent Python implementation (`tests/lock_test.py`) |
| Subscription lock like the phone: `x-hwid` / `x-pubkey` / `{hwid}` / `{pubkey}`, device-limit text (403), `Profile-Title`, `Subscription-Userinfo`, expired red text entry, hourly auto-update, re-check, self-signed pinning | done (Qt code not compiled in the authoring environment) |
| Folder animation like the phone (drop away, waterfall, card ripple), one timer, only visible cards animate | done |
| Latency = real round trip on an open connection (like a speed test) | done |
| Developer docs (About -> Developer docs), same API as the phone | done, `docs/sub.php` has the PHP example |
| Full-device capture (TUN mode, Settings → "TUN mode") | reworked in 1.2.0, see below. TCP + UDP (AJK and VLESS; UDP 443 dropped; ICMP not tunnelled). Needs administrator; the app asks for UAC itself. Untested on Windows |

## Build fix: "libssl-4-x64.dll was not found"
- GitHub now installs OpenSSL 4 (libssl-4-x64.dll), but packaging copied the first libssl-*-x64.dll it found, which
  could be an old 3.x copy. build-windows.ps1 now reads AJKVPN.exe's imports (dumpbin), copies exactly those OpenSSL
  DLLs, and fails the build if any DLL the exe needs is not in the package - a broken installer is never produced.

## UDP for games (Settings > "UDP: games, voice calls and QUIC through the VPN", on by default)
- On: every UDP packet goes through the server - games, voice / video calls, and QUIC (UDP 443) too. AJK, VLESS and
  VMess servers (SOCKS5 servers cannot carry UDP). Games need TUN mode: they ignore the Windows system proxy.
- Tuned for games: up to 512 UDP flows at once (was 128), flows idle for 3 min are closed (no pile-up over a long
  session), and in TUN mode a quiet UDP session is kept for 3 min (tun2socks' 1 min default cut pauses in a match).
- Off: only DNS goes over UDP. Changing the switch while connected takes effect at once.
- tests/udp_test.cpp: SOCKS5 UDP -> AJK UDP -> echo, and the switch (also run on GitHub; mock_server.py speaks AJK UDP).

## 1.3.7 - games (Roblox) no longer disconnect after a few minutes
- **XHTTP: the request limit of nginx / a CDN closed the tunnel.** Every game packet is one HTTP request and servers end a
  connection after N requests (nginx: 1000). The app opened a new tunnel, so the game server saw another UDP port and dropped
  the player ("no internet", error 277). Uploads now move to a fresh connection (opened in the background after 500 requests)
  inside the same session; packets refused at the limit are sent again. AJK XHTTP follows `Connection: close` the same way.
- UDP: every flow has its own send queue. A stuck or closing flow no longer holds up the game's packets.
- VMess: the connection was closed after 65536 packets; the counter wraps now, as in V2Ray / Xray.
- TUN mode: every 3 s the app checks that the packet engine runs (else it reconnects) and that the server's bypass route
  exists (else it is made again). Both, and every reset, are written to `%TEMP%\ajkvpn-net.log`.
- Tests: `tests/game_test.cpp` + `tests/h2_limit_server.go` (one session must survive the limits).

## 1.3.5 - hev-socks5-tunnel packet engine (TUN mode)
- TUN mode now runs **hev-socks5-tunnel** (C + lwIP, MIT) instead of tun2socks: lower and steadier ping, less CPU per Mbps.
  MTU 8500, 4 MB Wintun ring, SOCKS5 pipeline (no local round trips per new connection), UDP through UDP ASSOCIATE with a
  1 MB receive buffer (games, calls), quiet UDP sessions kept 3 min with the gaming switch on. The engine runs at above
  normal priority. Built from source in CI (`scripts\build-hev-windows.ps1`).
- tun2socks stays as automatic fallback: if hev cannot start or moves no traffic, the setup is redone with tun2socks
  (now with 4 MB TCP buffers + auto-tuning). Logs: `%TEMP%\ajkvpn-hev.log`, `%TEMP%\ajkvpn-tun2socks.log`.

## 1.3.4 - tray icon shows the VPN state
- The tray icon (next to the clock) gets a dot: green connected, amber connecting, red error; plain logo when off.
- Tooltip: state, time connected and server (it was cut off at Windows' 127-character limit).
- A short Windows notification when the VPN connects, disconnects or fails while the window is not in front.
- Started with Windows before the taskbar was ready: the icon did not appear. It is shown again once the taskbar is up.
- Icon missing altogether (not even under "^"): AJKVPN runs as administrator (TUN mode) and Windows blocked the
  taskbar's "add your icon again" message after explorer restarted. Those messages (and tray clicks) are allowed now,
  and every 10 s the app checks that Windows still has the icon and adds it again if not.
- Closing the window while the tray icon was missing quit the app and dropped the VPN; it now minimizes instead.
- Status line: "↑ speed ↓ speed · Total 12.3 MB" - the data used by this connection (sent + received) in place of the
  separate sent / received byte counts. The tray tooltip shows the total too.
- Windows 11 hides new tray icons under "^": drag AJKVPN onto the taskbar, or Settings > Personalization > Taskbar >
  Other system tray icons > AJKVPN: On.

## 1.3.3 - switching servers while connected: no freeze, no crash
- Crash: the old server's local proxy was destroyed while browser connections were still running on it; when one of
  them finished a moment later it wrote into freed memory and the app closed. Every connection now keeps the proxy alive
  until it ends, and stopping the proxy closes all of them (tests/switch_test.cpp reproduces the old crash under ASan).
- Freeze: the old session (all its connections, TUN routes and adapter, VDNS tunnel) was closed on the window's thread.
  It is closed in the background now; the new server waits only until the local port / TUN adapter are free.
- Clicking several servers quickly: only the last one connects, the others stop before they take the port.

## GitHub build: Windows 7 to 11
Every push builds two installers (Actions > Build Windows installer), both from Qt 6.8.3:
- artifact **AJKVPN-Windows-win10**: `AJKVPN-Setup-<ver>-win10.exe` + portable zip, Windows 10 / 11.
- artifact **AJKVPN-Windows-win7**: `AJKVPN-Setup-<ver>-win7.exe` + portable zip, Windows 7 SP1 / 8 / 8.1 (also runs on
  10 / 11): the Qt DLLs are swapped for the Windows 7/8 build of Qt 6.8.3 (crystalidea/qt6windows7).
Run the workflow by hand with "release" ticked to get both on one GitHub release.

## 1.3.2 - BBR v2 / BBR v3, compact picker (like Android 1.4.6)
- Settings > Congestion control: Default, BBR, **BBR v2** (stability and congestion handling), **BBR v3** (high speed,
  lower latency), CUBIC. Sent to the server in the command (3 = BBR v2, 4 = BBR v3); rpanel 0.3.11+ applies it to this
  PC's connection when its kernel has the algorithm, else BBR. Older servers use their default.
- The choice is one themed row (current algorithm in an accent pill with a chevron, its description under the title);
  click it for a compact picker with a description per option and a check on the current one.

## 1.3.1 - no mux, no QUIC, automatic recovery (like Android 1.4.4)
- Settings: the "Mux (XTCP / XUDP)", "Mux tunnels" and "QUIC through tunnel" options are gone. Every app connection gets
  its own tunnel again (the classic way) and QUIC is refused, so browsers use TCP. Old saved values are ignored.
- Automatic recovery after a network change: the 3 s network check (another adapter / address -> tunnels and, in TUN
  mode, the server's bypass route rebuilt) now also has a stall check: nothing came back for 15 s while apps only
  trickled out retries -> the path is dead, same rebuild. A real upload is never cut.

## Speed + stability update (same as Android 1.3.0)
Needs the updated AJK-VPN server for mux and the VDNS stream limit; older servers keep working the old way.
- **Network change recovery (main cause of "disconnect and reconnect to get internet back")**: every 3 s while connected the app
  checks the adapters and their IPv4 addresses (Wi-Fi <-> LAN <-> hotspot, DHCP renew, sleep / wake). On a change: in TUN mode the
  server's **bypass route is re-made through the new gateway / adapter** (before it stayed on the old one, so the tunnel's own
  traffic had no way out), mux tunnels and the VDNS tunnel are rebuilt, and running connections are reset so apps reconnect at once.
  `VpnController::networkChanged`, `TunSession::refreshRoutes`, `LocalProxy::resetFlows`, `Client::resetConnections`.
- **Mux (XTCP / XUDP), new** (`core/mux.cpp`, Settings: Mux on, 2 / 4 / 8 tunnels, default 4): app connections and UDP (DNS, games,
  calls, QUIC) open as streams inside a few warm tunnels: no TCP / TLS / WebSocket handshake per connection, 1 MB flow-control window per
  stream, load spread over several tunnels, ping after 3 s idle, a tunnel silent for 8 s (25 s on AJKDNS / DNS2) is killed so every
  stream on it fails at once. ws, xhttp, grpc, httpupgrade, dns, dns2. Older servers are detected (2 refusals) -> one tunnel per connection.
- **QUIC through tunnel, new** (Settings, off): UDP 443 is carried instead of dropped.
- **VDNS**: a watchdog closes a tunnel that hears nothing for 20 s (before, a dead path blocked the writers forever and the VPN had to be
  reconnected); 2048 streams per tunnel (was 256: filled right after connecting, the server answered new streams with FIN at once and the
  ping of the connected server showed "Timeout"); a full tunnel makes a new stream wait up to 3 s; a busy / failing stream never tears down
  a tunnel that still works.
- **Faster crypto**: ChaCha20-Poly1305 (every byte of every AJK transport) now uses OpenSSL's assembly version (AVX2 / AVX-512);
  the portable code is the fallback. Same bytes on the wire (checked against python-cryptography, `tests/crypto_vectors.py`).
- **Real ping**: `Client::latency` shows one round trip on an open connection (mux PING / PONG; older servers: best of 3 TCP connects),
  after an end-to-end check. The "- 60 %" scale is gone. The connected server gets one retry after 1.5 s before "Timeout".
- Subscription import was already like the phone (no name to type, folder named by `Profile-Title`, Paste = import, self-signed trusted
  on first use): unchanged.
- Tested on Linux: core compiled with OpenSSL 3; `tests/mux_test.cpp` against `tests/mux_refserver.py` (pipelined open, half close,
  refused target, 200 MB download, 30 MB upload echo, 24 parallel downloads over 4 tunnels, XUDP, old-server fallback, frozen tunnel
  detected in ~7 s, network-change kill + new session, PING / PONG); `vay_test`, crypto vectors and `integration_test.py` still pass.
  The Qt / Windows parts (settings, network watch, TUN route refresh) could not be compiled here.

## Build the installer (easiest: GitHub)
Push this folder to a GitHub repository. The workflow in `.github/workflows/build.yml` builds on a Windows
runner and uploads `AJKVPN-Setup-1.2.0.exe` and a portable zip as an artifact.

## TUN mode (1.2.0)
What changed, and why it was probably failing before:
- The server host name is resolved once and **pinned**; before, its address was looked up again after 10 minutes through Windows DNS, which in TUN mode goes into the tunnel itself, so the tunnel could not reconnect and stalled.
- Routes and the adapter address are set with the IP Helper API (no `netsh` / `route.exe` text), the bypass route for the server follows the real best route (also on-link), and every route is removed again on disconnect. Leftovers of a crash (routes, a stray `tun2socks.exe`) are cleaned up at the next start.
- The app waits until the Wintun adapter is really **up** (a leftover adapter exists but stays down).
- DNS: AAAA queries are answered empty, so apps stay on IPv4 and nothing leaks around the tunnel over IPv6.
- After setup a real request (`1.1.1.1:443`) is made through the adapter; if nothing comes back, connecting fails with the tun2socks log (`%TEMP%\ajkvpn-tun2socks.log`) instead of showing "Connected" with no traffic.
- The server address must have an IPv4 address in TUN mode.

## TUN mode files
`scripts\build-hev-windows.ps1` builds `hev-socks5-tunnel.exe` and `scripts\fetch-tun-deps.ps1` downloads `tun2socks.exe` (fallback) and `wintun.dll` into `third_party\` (CMake copies them next to the exe; the build script and installer include them). Log: `%TEMP%\ajkvpn-tun2socks.log`.

## Build locally
Install Visual Studio 2022 or newer (C++), Qt 6.5.3 (MSVC 2019 64-bit; Qt 6.6+ needs Windows 10+, see below), OpenSSL 3 or 4 (64-bit, full installer), Inno Setup 6 (optional), then, from any terminal:

    .\scripts\build-windows.ps1 -QtDir C:\Qt\6.5.3\msvc2019_64 -OpenSSLDir "C:\Program Files\OpenSSL-Win64"

The installer registers the `ajk://` protocol and can start the app with Windows.

## 1.2.0 additions
- Share dialog like the phone: **Lock**, **UUID lock** (only that device ID can import), **Expire date** (min / hour / day / month); the link updates live; Copy link or Save file.
- First install: **TUN mode on** (the app starts as administrator, one UAC prompt) and the **system proxy off**. TUN and the system proxy are never on together (Settings greys the proxy switch). An existing install keeps its own settings. "Start with Windows" will show the UAC prompt at each login while TUN mode is on.
- Folder bar like the phone: full pill shape, gradient + glow on the picked folder, icon + name + count, press shrink, pop on pick, pills fall in when the bar appears, picked pill scrolls to the middle.
- Many servers: only the cards on screen exist (pooled and re-filled while scrolling), latency tests run 8 at a time and the file is saved once per burst, so 5000 servers feel like 20.

## Locked links and subscriptions (same as the phone)
`docs/sub.php` + About -> *Developer docs* describe the API. The app sends `x-hwid`, `x-pubkey` (its P-256 public key, for `ajk://L2.` links that only this install can read), `x-device-os: Windows`, `x-device-os-version`, `x-device-model`, `x-app-version`. Build with your own L1 key: `cmake -DAJK_LOCK_KEY=... -DAJK_LOCK_AAD=... [-DAJK_LOCK_LEGACY=0]`.
Test the lock code: `tests/lock_test.py` (needs OpenSSL headers and `pip install cryptography`).

## Layout
- `core/` portable C++17 protocol code (crypto, link format, WebSocket/TLS, injector, tunnel, local proxy)
- `app/` Qt 6 Widgets UI
- `tests/` crypto vectors (vs python-cryptography), mock AJK server, integration + payload tests
- `installer/`, `scripts/`, `.github/`

## Transports
| Transport | What you need in the link | Notes |
|---|---|---|
| `ws` | address, port, secret, path | optional TLS, HTTP proxy + payload injector |
| `xhttp` | address, port, secret, path | optional TLS; one chunked GET (downlink) + sequenced POSTs (uplink); no proxy/payload |
| `dns` (AJKDNS) | address:port (UDP, default 53), secret, **host = NS-delegated zone**, `dns_type` txt/dnskey, optional `resolver=` | queries go to the resolver if set, otherwise straight to the server |
| `dns2` (AJKDNS2) | address:port (UDP, default 53), secret, **host = tag** (3-16 lowercase letters/digits), `dns_type` | no domain / NS record needed; always dials the server directly |

In TUN mode the server address (and the custom AJKDNS resolver, if any) gets a bypass route, so the transport sockets never loop back into the tunnel.

## Tested vs untested
The `core/` code was compiled and tested on Linux (`tests/e2e_transports.py` drives the C++ client against the real Python AJK server for ws, xhttp, dns/txt, dns/dnskey, dns2/txt, dns2/dnskey, with a lossy/reordering UDP relay for the DNS ones; TLS needs OpenSSL headers and was not part of that run): ChaCha20-Poly1305 / HMAC / HKDF / SHA vectors match
python-cryptography; end-to-end runs against a mock AJK server over WS and TLS covered HTTP proxy, CONNECT,
SOCKS5, 3 MB transfer, 20 parallel flows and the payload injector. The lock code (L1/L2) was compiled against OpenSSL 3 and checked against Python. The Qt UI (cards, animation, dialogs, subscription code), the Winsock path, the new TUN code, the Windows
certificate-store loading and the system-proxy code could not be compiled in the environment this was written in,
so expect to fix a few compile errors on the first Windows build.

## Older Windows (7 / 8 / 8.1)

Every official Qt 6 build, 6.5.3 included, calls Windows 10-only functions. On Windows 8 AJKVPN.exe stops with
"The procedure entry point SystemParametersInfoForDpi could not be located in ... Qt6Gui.dll" (older Qt: "d3d12.dll is missing").
`BUILD-BOTH.cmd` therefore builds the Windows 8 version with the same Qt 6.8.3 as the Windows 10 one and then runs
`scripts\patch-qt-win7.ps1`: it downloads the Windows 7 / 8 / 8.1 build of that exact Qt version
(github.com/crystalidea/qt6windows7, x64, available for Qt 6.6.0 - 6.8.5) and replaces, by file name, every Qt DLL and plugin
windeployqt deployed (Qt6Core, Qt6Gui, Qt6Widgets, Qt6Network, platforms\qwindows.dll, styles ...). Extraction uses 7-Zip if it is
installed, else the Windows 10/11 `tar`. By hand: `.\scripts\build-windows.ps1 -QtDir C:\Qt\6.8.3\msvc2022_64 -Tag win8 -Win7`.
On the Windows 7 / 8 PC run `vc_redist.x64.exe` from the zip once (Windows 7 / 8 also need their latest updates for it).
Windows 10 or 11 is still recommended.

## 1.3.0: VDNS + VLESS XHTTP (phone parity)
- New: `core/vaydns.cpp` (DNS framing, KCP, Noise, smux, UDP/DoT/DoH), `core/vaycrypto.cpp` (X25519, BLAKE2s), `core/v2xhttp.cpp`. ChaCha20-Poly1305 with AAD added to `core/crypto.cpp`.
- Links: `type=vdns` needs `host=<tunnel domain>`, `pubkey=<64 hex>`, optional `resolver=`; `hostHeader()` falls back to the SNI like the phone; `flow=xtls-rprx-*` in vless:// is ignored (REALITY is refused).
- TUN mode bypasses the VDNS resolver host; the shared VDNS tunnel is closed on disconnect and after 45 s without streams.
- Tests: `tests/vay_test.cpp`, `tests/profile_vdns_test.cpp`, `tests/v2x_test.cpp` (core only, Linux).
- Not ported: the phone's newer DNS/DNS2 engine tweaks; Windows keeps its own engine (dnstun.cpp).

## 1.2.1 - subscription import "Operation canceled"
* Subscription downloads use HTTP/1.1 (Qt 6 tried HTTP/2; a stream reset / GOAWAY from a CDN or panel ended the download at once
  with "Operation canceled").
* Not connected: the download tries the Windows system proxy first, then without any proxy (a stale proxy left by another VPN app
  no longer blocks the import).
* Download errors show their Qt error code, e.g. `[5]`, so the cause can be told apart.

## Setup installers (1.2.1)
`BUILD-BOTH.cmd` now also makes setup installers next to the portable zips:
* `dist\AJKVPN-Setup-1.2.1-win8.exe`  (Windows 7 SP1 / 8 / 8.1 / 10 / 11)
* `dist\AJKVPN-Setup-1.2.1-win10.exe` (Windows 10 / 11)

The setup shows a **Create a desktop shortcut** option (ticked), a Start menu shortcut, and "Start with Windows" (not ticked).
It closes a running AJKVPN before updating, installs the Visual C++ runtime when it is missing, registers ajk:// links and
adds an uninstaller. Inno Setup 6 is installed automatically on the first build (winget, or a download from jrsoftware.org).

## 1.3.0 - QR codes (like Android)
* **Scan QR code** (left menu, "Scan QR" button at the top, and on the empty screen):
  * *Scan screen*: reads every QR code shown on any monitor (browser, Telegram Desktop, a photo...). AJKVPN hides itself for a
    moment so it does not cover the code.
  * *Open image…*, *Paste image* (a copied picture / Win+Shift+S screenshot), or drop a picture on the dialog.
  * Works for ajk:// / vless:// / vmess:// links and subscription URLs: they are imported like a pasted link.
* **Import from clipboard / Paste** also reads a copied QR code picture.
* **Share / QR code** (right-click a server, or its share button): QR code of the link, updated live with the Lock / UUID /
  Expire options, plus **Save QR** (PNG) and **Copy QR** (paste the picture into a chat).
* Library: zxing-cpp 2.2.1 (Apache-2.0), downloaded once by CMake at configure time (internet needed on the first build).
