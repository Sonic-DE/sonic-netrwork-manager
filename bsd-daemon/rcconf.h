/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "backend.h"
#include "dbustypes.h"

#include <QHostAddress>
#include <QMap>
#include <QString>
#include <QStringList>

/*!
 * The network configuration in /etc/rc.conf, as `sysrc -a` reports it, for interfaces the system
 * brings up at boot.
 */
namespace RcConf {
struct InterfaceConfig {
    enum class Ipv4 {
        None,
        Dhcp,
        Static,
    };
    enum class Ipv6 {
        Ignore,
        Auto,
        Static,
    };

    QString name;
    Ipv4 ipv4 = Ipv4::None;
    QList<IpAddress> ipv4Addresses;
    QHostAddress ipv4Gateway;
    Ipv6 ipv6 = Ipv6::Ignore;
    QList<IpAddress> ipv6Addresses;
    QHostAddress ipv6Gateway;

    bool operator==(const InterfaceConfig &other) const = default;
};

// The "name: value" lines of `sysrc -a`.
QMap<QString, QString> parseSysrc(const QString &output);

// The configuration of each of the interfaces, from its own line or ifconfig_DEFAULT.
QList<InterfaceConfig> interfaces(const QMap<QString, QString> &variables, const QStringList &names);

// The connection that stands for an interface's configuration.
QString connectionUuid(const QString &interface);
VariantMapMap connectionSettings(const InterfaceConfig &config);
}
