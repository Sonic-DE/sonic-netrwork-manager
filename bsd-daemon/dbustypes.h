/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusObjectPath>
#include <QList>
#include <QMap>
#include <QVariantMap>

using ObjectPathList = QList<QDBusObjectPath>;
using VariantMapList = QList<QVariantMap>;
using VariantMapMap = QMap<QString, QVariantMap>;
using ByteArrayList = QList<QByteArray>;
using UIntList = QList<uint>;
using StringMap = QMap<QString, QString>;

// The Device StateReason property, (uu).
struct StateReason {
    uint state = 0;
    uint reason = 0;
};

bool operator==(const StateReason &a, const StateReason &b);
QDBusArgument &operator<<(QDBusArgument &argument, const StateReason &value);
const QDBusArgument &operator>>(const QDBusArgument &argument, StateReason &value);

Q_DECLARE_METATYPE(StateReason)

namespace DBusTypes {
void registerAll();
}
