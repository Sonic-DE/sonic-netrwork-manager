/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

#pragma once

#include <NetworkManager.h>

G_BEGIN_DECLS

// Messages follow NetworkManager's wording, so its translations apply when installed.
#define _(s) g_dgettext("NetworkManager", s)

#define SONIC_NM_DBUS_SERVICE "org.freedesktop.NetworkManager"
#define SONIC_NM_DBUS_PATH_SETTINGS "/org/freedesktop/NetworkManager/Settings"
#define SONIC_NM_DBUS_INTERFACE_SETTINGS "org.freedesktop.NetworkManager.Settings"
#define SONIC_NM_DBUS_INTERFACE_SETTINGS_CONNECTION "org.freedesktop.NetworkManager.Settings.Connection"

GQuark sonic_nm_utils_error_quark(void);
#define SONIC_NM_UTILS_ERROR (sonic_nm_utils_error_quark())

// Takes ownership of a floating or full reference to an a{sa{sv}} variant.
NMConnection *sonic_nm_simple_connection_new_from_dbus(GVariant *settings);

G_END_DECLS
