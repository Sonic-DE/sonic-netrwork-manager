# SPDX-FileCopyrightText: 2026 SonicDE Contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# The FreeBSD network daemon. Its D-Bus side builds everywhere so its tests run on Linux too.
find_package(SonicLogging ${KF6_MIN_VERSION} REQUIRED)

add_library(sonic-network-daemon-core STATIC
    activation.cpp
    authorizer.cpp
    backend.h
    daemon.cpp
    dbusobject.cpp
    dbustypes.cpp
    rcconf.cpp
    secretagents.cpp
    secrets.cpp
    settingsservice.cpp
    settingsvalue.cpp
    wifidevice.cpp
    wpa.cpp
)
target_include_directories(sonic-network-daemon-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} PRIVATE ${NETWORKMANAGER_INCLUDE_DIRS})
target_compile_definitions(sonic-network-daemon-core PRIVATE SONIC_NM_API_VERSION="${NETWORKMANAGER_VERSION}")
target_link_libraries(sonic-network-daemon-core PUBLIC Qt::Core Qt::DBus Qt::Network Sonic::Logging)

if(CMAKE_SYSTEM_NAME MATCHES "FreeBSD")
    add_library(sonic-network-daemon-freebsd STATIC freebsdbackend.cpp)
    target_link_libraries(sonic-network-daemon-freebsd PUBLIC sonic-network-daemon-core)
    # sonic-firewall's ipfw script and the directory it loads rule files from; hotspots share through them.
    target_compile_definitions(sonic-network-daemon-freebsd PRIVATE
        SONIC_FIREWALL_IPFW_SCRIPT="${KDE_INSTALL_FULL_SYSCONFDIR}/sonic-firewall/ipfw.sh"
        SONIC_FIREWALL_IPFW_DIR="/var/run/sonic-firewall/ipfw.d")

    add_executable(sonic-network-daemon main.cpp)
    target_link_libraries(sonic-network-daemon sonic-network-daemon-freebsd)
    # Optional; holds the connectivity check's URI when the administrator sets one.
    target_compile_definitions(sonic-network-daemon PRIVATE SONIC_NETWORK_DAEMON_CONFIG="${KDE_INSTALL_FULL_SYSCONFDIR}/sonic-network-daemon.conf")
    install(TARGETS sonic-network-daemon DESTINATION ${KDE_INSTALL_LIBEXECDIR})

    install(FILES org.freedesktop.NetworkManager.conf DESTINATION ${KDE_INSTALL_DBUSDIR}/system.d)
    install(FILES org.freedesktop.NetworkManager.policy DESTINATION ${KDE_INSTALL_DATADIR}/polkit-1/actions)
    set(SONIC_NETWORK_DAEMON ${KDE_INSTALL_FULL_LIBEXECDIR}/sonic-network-daemon)
    configure_file(sonic_network_daemon.in ${CMAKE_CURRENT_BINARY_DIR}/sonic_network_daemon @ONLY)
    install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/sonic_network_daemon DESTINATION ${KDE_INSTALL_SYSCONFDIR}/rc.d)
endif()

if(BUILD_TESTING)
    add_subdirectory(autotests)
endif()
