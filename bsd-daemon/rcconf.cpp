/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "rcconf.h"

#include <QRegularExpression>
#include <QUuid>

#include <bit>

namespace {
using InterfaceConfig = RcConf::InterfaceConfig;

// Names the connection UUIDs made from rc.conf, so each interface keeps its UUID.
const QUuid UuidNamespace(QStringLiteral("{6c1f8a4e-3b7d-4f52-9a0e-2d5c7b9e1f30}"));

// The prefix length of an ifconfig netmask, hexadecimal (0xffffff00) or dotted (255.255.255.0).
std::optional<uint> netmaskPrefix(const QString &netmask)
{
    quint32 mask = 0;
    if (netmask.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
        bool ok = false;
        mask = netmask.mid(2).toUInt(&ok, 16);
        if (!ok) {
            return std::nullopt;
        }
    } else {
        const QHostAddress address(netmask);
        if (address.protocol() != QAbstractSocket::IPv4Protocol) {
            return std::nullopt;
        }
        mask = address.toIPv4Address();
    }
    return uint(std::popcount(mask));
}

// FreeBSD's default for an address given without a netmask: its class.
uint classfulPrefix(const QHostAddress &address)
{
    const quint32 first = address.toIPv4Address() >> 24;
    return first < 128 ? 8 : first < 192 ? 16 : 24;
}

// Reads "inet ADDR[/LEN] [netmask MASK]" and "inet6 ADDR[/LEN] [prefixlen LEN]" and the DHCP and
// accept_rtadv keywords from one ifconfig_* value.
void parseIfconfig(const QString &value, InterfaceConfig &config)
{
    const QStringList words = value.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    for (qsizetype i = 0; i < words.size(); ++i) {
        const QString word = words.at(i);
        const QString upper = word.toUpper();
        if (upper == QLatin1String("DHCP") || upper == QLatin1String("SYNCDHCP") || upper == QLatin1String("NOSYNCDHCP")) {
            config.ipv4 = InterfaceConfig::Ipv4::Dhcp;
        } else if (word == QLatin1String("accept_rtadv")) {
            config.ipv6 = InterfaceConfig::Ipv6::Auto;
        } else if ((word == QLatin1String("inet") || word == QLatin1String("inet6")) && i + 1 < words.size()) {
            const bool ipv6 = word == QLatin1String("inet6");
            const QString text = words.at(i + 1);
            const QHostAddress address(text.section(u'/', 0, 0));
            if (address.isNull()) {
                continue;
            }
            ++i;
            std::optional<uint> prefix;
            if (text.contains(u'/')) {
                prefix = text.section(u'/', 1).toUInt();
            } else if (i + 2 < words.size() && (words.at(i + 1) == QLatin1String("netmask") || words.at(i + 1) == QLatin1String("prefixlen"))) {
                prefix = words.at(i + 1) == QLatin1String("netmask") ? netmaskPrefix(words.at(i + 2)) : words.at(i + 2).toUInt();
                i += 2;
            }
            if (ipv6) {
                config.ipv6 = InterfaceConfig::Ipv6::Static;
                config.ipv6Addresses.append({address, prefix.value_or(64)});
            } else {
                config.ipv4 = InterfaceConfig::Ipv4::Static;
                config.ipv4Addresses.append({address, prefix.value_or(classfulPrefix(address))});
            }
        }
    }
}

bool inSubnet(const QHostAddress &address, const QList<IpAddress> &addresses)
{
    return std::any_of(addresses.cbegin(), addresses.cend(), [&address](const IpAddress &own) {
        return address.isInSubnet(own.address, int(own.prefix));
    });
}

VariantMapList addressData(const QList<IpAddress> &addresses)
{
    VariantMapList data;
    for (const IpAddress &address : addresses) {
        data.append({{QStringLiteral("address"), address.address.toString()}, {QStringLiteral("prefix"), address.prefix}});
    }
    return data;
}
}

QMap<QString, QString> RcConf::parseSysrc(const QString &output)
{
    QMap<QString, QString> variables;
    const QStringList lines = output.split(u'\n', Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const qsizetype colon = line.indexOf(QLatin1String(": "));
        if (colon > 0) {
            variables.insert(line.left(colon), line.mid(colon + 2).trimmed());
        }
    }
    return variables;
}

QList<RcConf::InterfaceConfig> RcConf::interfaces(const QMap<QString, QString> &variables, const QStringList &names)
{
    QList<InterfaceConfig> configs;
    for (const QString &name : names) {
        const QString prefix = QStringLiteral("ifconfig_%1").arg(name);
        const QString line = variables.value(prefix, variables.value(QStringLiteral("ifconfig_DEFAULT")));
        const QString ipv6Line = variables.value(prefix + QLatin1String("_ipv6"));
        if (line.isEmpty() && ipv6Line.isEmpty()) {
            continue;
        }

        InterfaceConfig config;
        config.name = name;
        parseIfconfig(line, config);
        parseIfconfig(ipv6Line, config);
        for (int alias = 0; variables.contains(prefix + QStringLiteral("_alias%1").arg(alias)); ++alias) {
            parseIfconfig(variables.value(prefix + QStringLiteral("_alias%1").arg(alias)), config);
        }
        configs.append(config);
    }

    // The default routers are global; each belongs to the statically configured interface whose
    // subnet holds it. DHCP and router advertisements bring their own.
    const QHostAddress router4(variables.value(QStringLiteral("defaultrouter")));
    const QHostAddress router6(variables.value(QStringLiteral("ipv6_defaultrouter")));
    for (InterfaceConfig &config : configs) {
        if (config.ipv4 == InterfaceConfig::Ipv4::Static && !router4.isNull() && inSubnet(router4, config.ipv4Addresses)) {
            config.ipv4Gateway = router4;
        }
        if (config.ipv6 == InterfaceConfig::Ipv6::Static && !router6.isNull() && inSubnet(router6, config.ipv6Addresses)) {
            config.ipv6Gateway = router6;
        }
    }
    return configs;
}

QString RcConf::connectionUuid(const QString &interface)
{
    return QUuid::createUuidV5(UuidNamespace, QStringLiteral("rc.conf/%1").arg(interface)).toString(QUuid::WithoutBraces);
}

VariantMapMap RcConf::connectionSettings(const InterfaceConfig &config)
{
    VariantMapMap settings;
    settings[QStringLiteral("connection")] = {
        {QStringLiteral("id"), QStringLiteral("%1 (rc.conf)").arg(config.name)},
        {QStringLiteral("uuid"), connectionUuid(config.name)},
        {QStringLiteral("type"), QStringLiteral("802-3-ethernet")},
        {QStringLiteral("interface-name"), config.name},
        {QStringLiteral("autoconnect"), true},
    };
    settings[QStringLiteral("802-3-ethernet")] = QVariantMap();

    QVariantMap ipv4;
    switch (config.ipv4) {
    case InterfaceConfig::Ipv4::None:
        ipv4.insert(QStringLiteral("method"), QStringLiteral("disabled"));
        break;
    case InterfaceConfig::Ipv4::Dhcp:
        ipv4.insert(QStringLiteral("method"), QStringLiteral("auto"));
        break;
    case InterfaceConfig::Ipv4::Static:
        ipv4.insert(QStringLiteral("method"), QStringLiteral("manual"));
        ipv4.insert(QStringLiteral("address-data"), QVariant::fromValue(addressData(config.ipv4Addresses)));
        if (!config.ipv4Gateway.isNull()) {
            ipv4.insert(QStringLiteral("gateway"), config.ipv4Gateway.toString());
        }
        break;
    }
    settings[QStringLiteral("ipv4")] = ipv4;

    QVariantMap ipv6;
    switch (config.ipv6) {
    case InterfaceConfig::Ipv6::Ignore:
        ipv6.insert(QStringLiteral("method"), QStringLiteral("ignore"));
        break;
    case InterfaceConfig::Ipv6::Auto:
        ipv6.insert(QStringLiteral("method"), QStringLiteral("auto"));
        break;
    case InterfaceConfig::Ipv6::Static:
        ipv6.insert(QStringLiteral("method"), QStringLiteral("manual"));
        ipv6.insert(QStringLiteral("address-data"), QVariant::fromValue(addressData(config.ipv6Addresses)));
        if (!config.ipv6Gateway.isNull()) {
            ipv6.insert(QStringLiteral("gateway"), config.ipv6Gateway.toString());
        }
        break;
    }
    settings[QStringLiteral("ipv6")] = ipv6;
    return settings;
}
