/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "activation.h"

#include "rcconf.h"
#include "settingsvalue.h"

#include <QtEndian>

namespace {
using Plan = Activation::Plan;

QList<IpAddress> addressData(const QVariantMap &setting)
{
    QList<IpAddress> addresses;
    const VariantMapList data = setting.value(QStringLiteral("address-data")).value<VariantMapList>();
    for (const QVariantMap &entry : data) {
        const QHostAddress address(entry.value(QStringLiteral("address")).toString());
        if (!address.isNull()) {
            addresses.append({address, entry.value(QStringLiteral("prefix")).toUInt()});
        }
    }
    return addresses;
}

// IPv4 addresses travel in network byte order in NetworkManager's settings.
QHostAddress ipv4FromNetworkOrder(uint value)
{
    return QHostAddress(qFromBigEndian(quint32(value)));
}

QString withPrefix(const IpAddress &address)
{
    return QStringLiteral("%1/%2").arg(address.address.toString()).arg(address.prefix);
}

std::optional<QString> readIpv4(const QVariantMap &setting, Plan &plan)
{
    const QString method = setting.value(QStringLiteral("method"), QStringLiteral("auto")).toString();
    if (method == QLatin1String("auto")) {
        plan.ipv4 = Plan::Ipv4::Dhcp;
    } else if (method == QLatin1String("manual")) {
        plan.ipv4 = Plan::Ipv4::Static;
    } else if (method == QLatin1String("link-local")) {
        plan.ipv4 = Plan::Ipv4::LinkLocal;
    } else if (method == QLatin1String("disabled")) {
        plan.ipv4 = Plan::Ipv4::Disabled;
    } else if (method == QLatin1String("shared")) {
        return QStringLiteral("Sharing a connection isn't available on this system yet");
    } else {
        return QStringLiteral("Unknown IPv4 method %1").arg(method);
    }

    plan.ipv4Addresses = addressData(setting);
    // Older clients send the deprecated (address, prefix, gateway) triples instead.
    const QList<UIntList> triples = setting.value(QStringLiteral("addresses")).value<QList<UIntList>>();
    if (plan.ipv4Addresses.isEmpty()) {
        for (const UIntList &triple : triples) {
            if (triple.size() >= 2) {
                plan.ipv4Addresses.append({ipv4FromNetworkOrder(triple.at(0)), triple.at(1)});
            }
        }
    }
    plan.ipv4Gateway = QHostAddress(setting.value(QStringLiteral("gateway")).toString());
    if (plan.ipv4Gateway.isNull() && !triples.isEmpty() && triples.first().size() >= 3 && triples.first().at(2) != 0) {
        plan.ipv4Gateway = ipv4FromNetworkOrder(triples.first().at(2));
    }
    if (plan.ipv4 == Plan::Ipv4::Static && plan.ipv4Addresses.isEmpty()) {
        return QStringLiteral("ipv4.addresses: a manual configuration needs an address");
    }

    const UIntList dns = setting.value(QStringLiteral("dns")).value<UIntList>();
    for (uint server : dns) {
        plan.nameservers.append(ipv4FromNetworkOrder(server));
    }
    plan.searches += setting.value(QStringLiteral("dns-search")).toStringList();
    return std::nullopt;
}

std::optional<QString> readIpv6(const QVariantMap &setting, Plan &plan)
{
    const QString method = setting.value(QStringLiteral("method"), QStringLiteral("auto")).toString();
    if (method == QLatin1String("auto")) {
        plan.ipv6 = Plan::Ipv6::Auto;
    } else if (method == QLatin1String("manual")) {
        plan.ipv6 = Plan::Ipv6::Static;
    } else if (method == QLatin1String("link-local")) {
        plan.ipv6 = Plan::Ipv6::LinkLocal;
    } else if (method == QLatin1String("ignore")) {
        plan.ipv6 = Plan::Ipv6::Ignore;
    } else if (method == QLatin1String("disabled")) {
        plan.ipv6 = Plan::Ipv6::Disabled;
    } else if (method == QLatin1String("dhcp")) {
        return QStringLiteral("DHCPv6 isn't available on this system yet");
    } else if (method == QLatin1String("shared")) {
        return QStringLiteral("Sharing a connection isn't available on this system yet");
    } else {
        return QStringLiteral("Unknown IPv6 method %1").arg(method);
    }

    plan.ipv6Addresses = addressData(setting);
    if (plan.ipv6Addresses.isEmpty()) {
        const QList<Ip6AddressStruct> addresses = setting.value(QStringLiteral("addresses")).value<QList<Ip6AddressStruct>>();
        for (const Ip6AddressStruct &address : addresses) {
            if (address.address.size() == 16) {
                plan.ipv6Addresses.append({QHostAddress(reinterpret_cast<const quint8 *>(address.address.constData())), address.prefix});
            }
        }
    }
    plan.ipv6Gateway = QHostAddress(setting.value(QStringLiteral("gateway")).toString());
    if (plan.ipv6 == Plan::Ipv6::Static && plan.ipv6Addresses.isEmpty()) {
        return QStringLiteral("ipv6.addresses: a manual configuration needs an address");
    }

    const ByteArrayList dns = setting.value(QStringLiteral("dns")).value<ByteArrayList>();
    for (const QByteArray &server : dns) {
        if (server.size() == 16) {
            plan.nameservers.append(QHostAddress(reinterpret_cast<const quint8 *>(server.constData())));
        }
    }
    plan.searches += setting.value(QStringLiteral("dns-search")).toStringList();
    return std::nullopt;
}
}

bool Activation::Plan::needsAddress() const
{
    return ipv4 == Ipv4::Dhcp || ipv4 == Ipv4::Static || ipv6 == Ipv6::Auto || ipv6 == Ipv6::Static;
}

std::optional<Activation::Plan> Activation::plan(const VariantMapMap &settings, QString *error)
{
    Plan plan;
    if (const auto problem = readIpv4(settings.value(QStringLiteral("ipv4")), plan)) {
        *error = *problem;
        return std::nullopt;
    }
    if (const auto problem = readIpv6(settings.value(QStringLiteral("ipv6")), plan)) {
        *error = *problem;
        return std::nullopt;
    }
    return plan;
}

Activation::RcConfChange Activation::rcConfChange(const QString &interface, const std::optional<Plan> &plan, const QMap<QString, QString> &current)
{
    RcConfChange change;
    const QString base = QStringLiteral("ifconfig_%1").arg(interface);

    if (plan) {
        switch (plan->ipv4) {
        case Plan::Ipv4::Dhcp:
            change.set.insert(base, QStringLiteral("DHCP"));
            break;
        case Plan::Ipv4::Static:
            change.set.insert(base, QStringLiteral("inet %1").arg(withPrefix(plan->ipv4Addresses.first())));
            break;
        case Plan::Ipv4::LinkLocal:
        case Plan::Ipv4::Disabled:
            change.set.insert(base, QStringLiteral("up"));
            break;
        }

        // Every further address is an alias, IPv4 first.
        QStringList aliases;
        for (qsizetype i = 1; plan->ipv4 == Plan::Ipv4::Static && i < plan->ipv4Addresses.size(); ++i) {
            aliases.append(QStringLiteral("inet %1").arg(withPrefix(plan->ipv4Addresses.at(i))));
        }
        for (qsizetype i = 1; plan->ipv6 == Plan::Ipv6::Static && i < plan->ipv6Addresses.size(); ++i) {
            aliases.append(QStringLiteral("inet6 %1").arg(withPrefix(plan->ipv6Addresses.at(i))));
        }
        for (qsizetype i = 0; i < aliases.size(); ++i) {
            change.set.insert(base + QStringLiteral("_alias%1").arg(i), aliases.at(i));
        }

        switch (plan->ipv6) {
        case Plan::Ipv6::Auto:
            change.set.insert(base + QLatin1String("_ipv6"), QStringLiteral("inet6 accept_rtadv"));
            break;
        case Plan::Ipv6::Static:
            change.set.insert(base + QLatin1String("_ipv6"), QStringLiteral("inet6 %1").arg(withPrefix(plan->ipv6Addresses.first())));
            break;
        case Plan::Ipv6::LinkLocal:
            change.set.insert(base + QLatin1String("_ipv6"), QStringLiteral("inet6 auto_linklocal"));
            break;
        case Plan::Ipv6::Disabled:
            change.set.insert(base + QLatin1String("_ipv6"), QStringLiteral("inet6 ifdisabled"));
            break;
        case Plan::Ipv6::Ignore:
            break;
        }

        if (plan->ipv4 == Plan::Ipv4::Static && !plan->ipv4Gateway.isNull()) {
            change.set.insert(QStringLiteral("defaultrouter"), plan->ipv4Gateway.toString());
        }
        if (plan->ipv6 == Plan::Ipv6::Static && !plan->ipv6Gateway.isNull()) {
            change.set.insert(QStringLiteral("ipv6_defaultrouter"), plan->ipv6Gateway.toString());
        }
    }

    // Whatever configured the interface before and isn't set again goes, including the default
    // routers that belonged to it.
    QStringList previous;
    for (auto it = current.cbegin(); it != current.cend(); ++it) {
        if (it.key() == base || it.key() == base + QLatin1String("_ipv6") || it.key().startsWith(base + QLatin1String("_alias"))) {
            previous.append(it.key());
        }
    }
    const QList<RcConf::InterfaceConfig> before = RcConf::interfaces(current, {interface});
    if (!before.isEmpty() && !before.first().ipv4Gateway.isNull()) {
        previous.append(QStringLiteral("defaultrouter"));
    }
    if (!before.isEmpty() && !before.first().ipv6Gateway.isNull()) {
        previous.append(QStringLiteral("ipv6_defaultrouter"));
    }
    for (const QString &name : std::as_const(previous)) {
        if (!change.set.contains(name)) {
            change.remove.append(name);
        }
    }
    return change;
}
