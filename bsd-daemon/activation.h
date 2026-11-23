/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "backend.h"
#include "dbustypes.h"

#include <QHostAddress>
#include <QMap>
#include <QStringList>

#include <optional>

/*!
 * What activating a wired connection does to an interface, read from its settings, and the
 * rc.conf variables that bring the same configuration up at boot.
 */
namespace Activation {
struct Plan {
    enum class Ipv4 {
        Dhcp,
        Static,
        LinkLocal,
        Disabled,
    };
    enum class Ipv6 {
        Auto,
        Static,
        LinkLocal,
        Ignore,
        Disabled,
    };

    Ipv4 ipv4 = Ipv4::Dhcp;
    QList<IpAddress> ipv4Addresses;
    QHostAddress ipv4Gateway;
    Ipv6 ipv6 = Ipv6::Ignore;
    QList<IpAddress> ipv6Addresses;
    QHostAddress ipv6Gateway;
    // Name servers and search domains the daemon sets itself (DHCP brings its own).
    QList<QHostAddress> nameservers;
    QStringList searches;

    // Whether the interface has to get an address before the connection counts as active.
    bool needsAddress() const;
};

// The plan for a connection's settings; error says why there is none.
std::optional<Plan> plan(const VariantMapMap &settings, QString *error);

struct RcConfChange {
    QMap<QString, QString> set;
    QStringList remove;
};

// The rc.conf changes that configure the interface as the plan does, or remove its configuration
// when there is no plan. current holds rc.conf's variables now.
RcConfChange rcConfChange(const QString &interface, const std::optional<Plan> &plan, const QMap<QString, QString> &current);
}
