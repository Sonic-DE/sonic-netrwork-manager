# SPDX-FileCopyrightText: 2026 SonicDE Contributors
# SPDX-License-Identifier: GPL-2.0-or-later

include(ECMAddTests)

find_package(Qt6 ${QT_MIN_VERSION} CONFIG REQUIRED COMPONENTS Test)
find_program(DBUS_DAEMON_EXECUTABLE dbus-daemon REQUIRED)

ecm_add_test(daemontest.cpp
    TEST_NAME sonic-network-daemon-test
    LINK_LIBRARIES Qt::Test sonic-network-daemon-core KF6::NetworkManagerQt
)
target_compile_definitions(sonic-network-daemon-test PRIVATE
    DBUS_DAEMON="${DBUS_DAEMON_EXECUTABLE}"
    BUS_POLICY="${CMAKE_CURRENT_SOURCE_DIR}/../org.freedesktop.NetworkManager.conf"
    SONIC_NM_API_VERSION="${NETWORKMANAGER_VERSION}"
)

ecm_add_test(settingstest.cpp
    TEST_NAME sonic-network-daemon-settings-test
    LINK_LIBRARIES Qt::Test sonic-network-daemon-core
)

if(CMAKE_SYSTEM_NAME MATCHES "FreeBSD")
    ecm_add_test(freebsdbackendtest.cpp
        TEST_NAME sonic-network-daemon-freebsd-test
        LINK_LIBRARIES Qt::Test sonic-network-daemon-freebsd
    )
endif()
