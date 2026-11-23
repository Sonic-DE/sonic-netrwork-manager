/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "dbustypes.h"

#include <QByteArray>
#include <QString>
#include <QVariant>

#include <optional>

// The deprecated IPv6 address and route structures of NetworkManager's settings, (ayuay) and (ayuayu).
struct Ip6AddressStruct {
    QByteArray address;
    uint prefix = 0;
    QByteArray gateway;
};
struct Ip6RouteStruct {
    QByteArray destination;
    uint prefix = 0;
    QByteArray nextHop;
    uint metric = 0;
};

bool operator==(const Ip6AddressStruct &a, const Ip6AddressStruct &b);
bool operator==(const Ip6RouteStruct &a, const Ip6RouteStruct &b);
QDBusArgument &operator<<(QDBusArgument &argument, const Ip6AddressStruct &value);
const QDBusArgument &operator>>(const QDBusArgument &argument, Ip6AddressStruct &value);
QDBusArgument &operator<<(QDBusArgument &argument, const Ip6RouteStruct &value);
const QDBusArgument &operator>>(const QDBusArgument &argument, Ip6RouteStruct &value);
QDataStream &operator<<(QDataStream &stream, const Ip6AddressStruct &value);
QDataStream &operator>>(QDataStream &stream, Ip6AddressStruct &value);
QDataStream &operator<<(QDataStream &stream, const Ip6RouteStruct &value);
QDataStream &operator>>(QDataStream &stream, Ip6RouteStruct &value);

Q_DECLARE_METATYPE(Ip6AddressStruct)
Q_DECLARE_METATYPE(Ip6RouteStruct)

/*!
 * Connection settings as typed Qt values: each value has the Qt type that QtDBus sends with the
 * D-Bus signature the client used, so settings go back out exactly as they came in, also after
 * being stored on disk.
 */
namespace SettingsValue {
void registerTypes();

// Converts the a{sa{sv}} argument of a call; error says what isn't supported.
std::optional<VariantMapMap> fromArgument(const QVariant &argument, QString *error);

QByteArray serialize(const VariantMapMap &settings);
std::optional<VariantMapMap> deserialize(const QByteArray &data);
}
