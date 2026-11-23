/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "dbustypes.h"

#include <QDBusMetaType>

bool operator==(const StateReason &a, const StateReason &b)
{
    return a.state == b.state && a.reason == b.reason;
}

QDBusArgument &operator<<(QDBusArgument &argument, const StateReason &value)
{
    argument.beginStructure();
    argument << value.state << value.reason;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, StateReason &value)
{
    argument.beginStructure();
    argument >> value.state >> value.reason;
    argument.endStructure();
    return argument;
}

void DBusTypes::registerAll()
{
    qDBusRegisterMetaType<ObjectPathList>();
    qDBusRegisterMetaType<VariantMapList>();
    qDBusRegisterMetaType<VariantMapMap>();
    qDBusRegisterMetaType<ByteArrayList>();
    qDBusRegisterMetaType<UIntList>();
    qDBusRegisterMetaType<StringMap>();
    qDBusRegisterMetaType<StateReason>();
}
