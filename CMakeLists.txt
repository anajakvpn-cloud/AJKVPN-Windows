cmake_minimum_required(VERSION 3.21)
project(AJKVPN VERSION 1.3.6 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Network)
if(WIN32 AND Qt6_VERSION VERSION_GREATER_EQUAL 6.6)
    message(STATUS "Qt ${Qt6_VERSION}: official Qt 6 DLLs need Windows 10+. For Windows 7/8/8.1 build with scripts/build-windows.ps1 -Win7 (BUILD-BOTH.cmd does): the DLLs are swapped for the Windows 7/8 build of the same Qt version.")
endif()
find_package(OpenSSL REQUIRED)          # TLS for the AJK transport (OpenSSL 3.x)

add_library(ajkcore STATIC
    core/crypto.cpp core/profile.cpp core/net.cpp core/ajk.cpp core/localproxy.cpp
    core/xhttp.cpp core/dnstun.cpp core/lock.cpp core/vaycrypto.cpp core/vaydns.cpp core/v2xhttp.cpp core/mux.cpp)
target_include_directories(ajkcore PUBLIC core)
target_compile_definitions(ajkcore PUBLIC AJK_WITH_TLS)
# Your own L1 lock key (like ajkLockKey / ajkLockAad on the phone): cmake -DAJK_LOCK_KEY="my secret phrase" -DAJK_LOCK_AAD="MY-L1" [-DAJK_LOCK_LEGACY=0]
set(AJK_LOCK_KEY "" CACHE STRING "Seed of the ajk://L1. lock key (empty = built-in default)")
set(AJK_LOCK_AAD "" CACHE STRING "AAD text bound to every ajk://L1. link (empty = built-in default)")
set(AJK_LOCK_LEGACY 1 CACHE STRING "1 = still accept L1 links made with the old default key, 0 = only yours")
target_compile_definitions(ajkcore PRIVATE AJK_LOCK_KEY="${AJK_LOCK_KEY}" AJK_LOCK_AAD="${AJK_LOCK_AAD}" AJK_LOCK_LEGACY=${AJK_LOCK_LEGACY})
target_link_libraries(ajkcore PUBLIC OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
    target_link_libraries(ajkcore PUBLIC ws2_32 crypt32 bcrypt)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(ajkcore PUBLIC Threads::Threads)
endif()

# ---- QR codes (scan + share): zxing-cpp, downloaded once at configure time (zip: no git needed), built static
include(FetchContent)
# zxing-cpp 2.2 names its options BUILD_*, 2.3+ ZXING_*: set both. Examples / tests OFF: they download more code with git.
foreach(pre BUILD ZXING)
    set(${pre}_READERS ON CACHE BOOL "" FORCE)
    set(${pre}_WRITERS ON CACHE STRING "" FORCE)
    set(${pre}_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(${pre}_BLACKBOX_TESTS OFF CACHE BOOL "" FORCE)
    set(${pre}_UNIT_TESTS OFF CACHE BOOL "" FORCE)
    set(${pre}_PYTHON_MODULE OFF CACHE BOOL "" FORCE)
    set(${pre}_C_API OFF CACHE BOOL "" FORCE)
endforeach()
set(BUILD_DEPENDENCIES "LOCAL" CACHE STRING "" FORCE)
set(ZXING_DEPENDENCIES "LOCAL" CACHE STRING "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zxing
    URL https://github.com/zxing-cpp/zxing-cpp/archive/refs/tags/v2.2.1.zip
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(zxing)

set(APP_SRC
    app/main.cpp app/mainwindow.cpp app/widgets.cpp app/dialogs.cpp app/store.cpp
    app/subscription.cpp app/flags.cpp app/l10n.cpp app/l10n.h app/strings_km.h app/vpncontroller.cpp app/sysproxy.cpp app/tunmode.cpp app/qr.cpp app/qr.h
    app/resources/resources.qrc
    app/theme.h app/logowidget.h app/flags.h app/widgets.h app/dialogs.h app/mainwindow.h app/store.h app/subscription.h app/vpncontroller.h)  # headers listed so AUTOMOC sees Q_OBJECT in header-only classes (Themes)
if(WIN32)
    list(APPEND APP_SRC app/resources/app.rc)
    add_executable(AJKVPN WIN32 ${APP_SRC})
else()
    add_executable(AJKVPN ${APP_SRC})
endif()
target_link_libraries(AJKVPN PRIVATE ajkcore Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network ZXing::ZXing)
if(WIN32)
    target_link_libraries(AJKVPN PRIVATE iphlpapi shell32 advapi32 crypt32)
    # TUN mode helpers: run scripts/fetch-tun-deps.ps1 + scripts/build-hev-windows.ps1 once, they are copied next to the exe on every build
    foreach(f hev-socks5-tunnel.exe tun2socks.exe wintun.dll)
        if(EXISTS "${CMAKE_SOURCE_DIR}/third_party/${f}")
            add_custom_command(TARGET AJKVPN POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/third_party/${f}" "$<TARGET_FILE_DIR:AJKVPN>/${f}")
        endif()
    endforeach()
endif()
if(MSVC)
    target_compile_options(AJKVPN PRIVATE /utf-8 /W3)
    target_compile_options(ajkcore PRIVATE /utf-8)
endif()

# Command-line test tool (not installed)
add_executable(ajk_cli tests/ajk_cli.cpp)
target_link_libraries(ajk_cli PRIVATE ajkcore)
add_executable(lock_cli tests/lock_cli.cpp)
if(NOT WIN32)   # VDNS loopback test (in-process server, UDP on 127.0.0.1): ./vay_test
    add_executable(vay_test tests/vay_test.cpp)
    target_link_libraries(vay_test PRIVATE ajkcore)
    # AJK-MUX client test: python3 tests/mux_targets.py & python3 tests/mux_refserver.py 9230 mux & ./mux_test 9230 mux  (also: old, freeze)
    add_executable(mux_test tests/mux_test.cpp)
    target_link_libraries(mux_test PRIVATE ajkcore)
    # server switch while downloads run (proxy torn down in the background, next one on the same port)
    add_executable(switch_test tests/switch_test.cpp)
    target_link_libraries(switch_test PRIVATE ajkcore)
endif()
target_link_libraries(lock_cli PRIVATE ajkcore)

if(WIN32)
    install(TARGETS AJKVPN RUNTIME DESTINATION .)
endif()
