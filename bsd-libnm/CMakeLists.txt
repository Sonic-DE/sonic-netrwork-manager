# SPDX-FileCopyrightText: 2026 SonicDE Contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# FreeBSD's networkmanager-shim installs libnm's headers but only a stub library.
# This implements the libnm functions SonicDE calls, against the NetworkManager
# D-Bus service and NetworkManager's VPN plugin files.

pkg_check_modules(SONIC_LIBNM_GLIB REQUIRED IMPORTED_TARGET gio-2.0 gmodule-2.0)
pkg_get_variable(SONIC_NM_PREFIX libnm prefix)
pkg_get_variable(SONIC_NM_LIBDIR libnm libdir)
pkg_get_variable(SONIC_NM_VPNSERVICEDIR libnm vpnservicedir)

add_library(sonic-libnm SHARED
    nm-client.c
    nm-conn-utils.c
    nm-simple-connection.c
    nm-vpn-editor-plugin.c
    nm-vpn-plugin-info.c
)

# The libnm functions are this library's interface, so they keep default visibility.
set_target_properties(sonic-libnm PROPERTIES C_STANDARD 11 C_VISIBILITY_PRESET default)
target_include_directories(sonic-libnm PRIVATE ${NETWORKMANAGER_INCLUDE_DIRS})
target_compile_definitions(sonic-libnm PRIVATE
    SONIC_NM_VPN_DIR_LIB="${SONIC_NM_VPNSERVICEDIR}"
    SONIC_NM_VPN_DIR_ETC="${SONIC_NM_PREFIX}/etc/NetworkManager/VPN"
    SONIC_NM_VPN_PLUGIN_DIR="${SONIC_NM_LIBDIR}/NetworkManager"
)
target_link_libraries(sonic-libnm PRIVATE PkgConfig::SONIC_LIBNM_GLIB)

install(TARGETS sonic-libnm ${KDE_INSTALL_TARGETS_DEFAULT_ARGS})

# Every user of libnm gets the implementation along with the shim.
set_property(TARGET PkgConfig::NETWORKMANAGER APPEND PROPERTY INTERFACE_LINK_LIBRARIES sonic-libnm)
