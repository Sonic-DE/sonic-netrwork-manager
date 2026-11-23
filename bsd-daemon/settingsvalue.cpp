/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "settingsvalue.h"

#include <QDBusMetaType>
#include <QDBusVariant>
#include <QDataStream>
#include <QHash>
#include <QIODevice>

namespace {
const QByteArray Magic = QByteArrayLiteral("SONICNM1");
constexpr QDataStream::Version StreamVersion = QDataStream::Qt_6_5;

// Every type a setting value may have, by D-Bus signature.
QHash<QString, QMetaType> &types()
{
    static QHash<QString, QMetaType> types;
    return types;
}

template<typename T>
void addType(bool registerWithDBus)
{
    // Registered by name too, so stored settings can be read back.
    qRegisterMetaType<T>();
    if (registerWithDBus) {
        qDBusRegisterMetaType<T>();
    }
    const QMetaType type = QMetaType::fromType<T>();
    types().insert(QString::fromLatin1(QDBusMetaType::typeToSignature(type)), type);
}

QString signatureOf(QMetaType type)
{
    return QString::fromLatin1(QDBusMetaType::typeToSignature(type));
}

std::optional<QVariant> normalize(const QVariant &value, QString *error)
{
    if (value.metaType() == QMetaType::fromType<QDBusVariant>()) {
        return normalize(value.value<QDBusVariant>().variant(), error);
    }
    if (value.metaType() == QMetaType::fromType<QDBusArgument>()) {
        const QDBusArgument argument = value.value<QDBusArgument>();
        const QString signature = argument.currentSignature();
        const QMetaType type = types().value(signature);
        QVariant typed(type);
        if (!type.isValid() || !QDBusMetaType::demarshall(argument, type, typed.data())) {
            *error = QStringLiteral("values of type %1 aren't supported").arg(signature);
            return std::nullopt;
        }
        return normalize(typed, error);
    }
    if (value.metaType() == QMetaType::fromType<QVariantMap>()) {
        QVariantMap map = value.toMap();
        for (auto it = map.begin(); it != map.end(); ++it) {
            const std::optional<QVariant> typed = normalize(it.value(), error);
            if (!typed) {
                return std::nullopt;
            }
            it.value() = *typed;
        }
        return map;
    }
    if (value.metaType() == QMetaType::fromType<VariantMapList>()) {
        VariantMapList list = value.value<VariantMapList>();
        for (QVariantMap &map : list) {
            const std::optional<QVariant> typed = normalize(map, error);
            if (!typed) {
                return std::nullopt;
            }
            map = typed->toMap();
        }
        return QVariant::fromValue(list);
    }
    if (!types().contains(signatureOf(value.metaType()))) {
        *error = QStringLiteral("values of type %1 aren't supported").arg(QString::fromLatin1(value.metaType().name()));
        return std::nullopt;
    }
    return value;
}
}

bool operator==(const Ip6AddressStruct &a, const Ip6AddressStruct &b)
{
    return a.address == b.address && a.prefix == b.prefix && a.gateway == b.gateway;
}

bool operator==(const Ip6RouteStruct &a, const Ip6RouteStruct &b)
{
    return a.destination == b.destination && a.prefix == b.prefix && a.nextHop == b.nextHop && a.metric == b.metric;
}

QDBusArgument &operator<<(QDBusArgument &argument, const Ip6AddressStruct &value)
{
    argument.beginStructure();
    argument << value.address << value.prefix << value.gateway;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, Ip6AddressStruct &value)
{
    argument.beginStructure();
    argument >> value.address >> value.prefix >> value.gateway;
    argument.endStructure();
    return argument;
}

QDBusArgument &operator<<(QDBusArgument &argument, const Ip6RouteStruct &value)
{
    argument.beginStructure();
    argument << value.destination << value.prefix << value.nextHop << value.metric;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, Ip6RouteStruct &value)
{
    argument.beginStructure();
    argument >> value.destination >> value.prefix >> value.nextHop >> value.metric;
    argument.endStructure();
    return argument;
}

QDataStream &operator<<(QDataStream &stream, const Ip6AddressStruct &value)
{
    return stream << value.address << value.prefix << value.gateway;
}

QDataStream &operator>>(QDataStream &stream, Ip6AddressStruct &value)
{
    return stream >> value.address >> value.prefix >> value.gateway;
}

QDataStream &operator<<(QDataStream &stream, const Ip6RouteStruct &value)
{
    return stream << value.destination << value.prefix << value.nextHop << value.metric;
}

QDataStream &operator>>(QDataStream &stream, Ip6RouteStruct &value)
{
    return stream >> value.destination >> value.prefix >> value.nextHop >> value.metric;
}

void SettingsValue::registerTypes()
{
    if (!types().isEmpty()) {
        return;
    }
    // Types QtDBus knows by itself.
    addType<bool>(false);
    addType<uchar>(false);
    addType<short>(false);
    addType<ushort>(false);
    addType<int>(false);
    addType<uint>(false);
    addType<qlonglong>(false);
    addType<qulonglong>(false);
    addType<double>(false);
    addType<QString>(false);
    addType<QByteArray>(false);
    addType<QStringList>(false);
    addType<QVariantMap>(false);
    // Types NetworkManager's settings use beyond those.
    addType<UIntList>(true);
    addType<QList<int>>(true);
    addType<ByteArrayList>(true);
    addType<StringMap>(true);
    addType<VariantMapList>(true);
    addType<QList<UIntList>>(true);
    // The lists' elements first: QtDBus marshals lists through them.
    qDBusRegisterMetaType<Ip6AddressStruct>();
    qDBusRegisterMetaType<Ip6RouteStruct>();
    addType<QList<Ip6AddressStruct>>(true);
    addType<QList<Ip6RouteStruct>>(true);
}

std::optional<VariantMapMap> SettingsValue::fromArgument(const QVariant &argument, QString *error)
{
    if (argument.metaType() != QMetaType::fromType<QDBusArgument>() || argument.value<QDBusArgument>().currentSignature() != QLatin1String("a{sa{sv}}")) {
        *error = QStringLiteral("connection settings must be of type a{sa{sv}}");
        return std::nullopt;
    }
    VariantMapMap settings = qdbus_cast<VariantMapMap>(argument);
    for (auto setting = settings.begin(); setting != settings.end(); ++setting) {
        for (auto it = setting->begin(); it != setting->end(); ++it) {
            QString why;
            const std::optional<QVariant> typed = normalize(it.value(), &why);
            if (!typed) {
                *error = QStringLiteral("%1.%2: %3").arg(setting.key(), it.key(), why);
                return std::nullopt;
            }
            it.value() = *typed;
        }
    }
    return settings;
}

QByteArray SettingsValue::serialize(const VariantMapMap &settings)
{
    QByteArray data;
    QDataStream stream(&data, QIODevice::WriteOnly);
    stream.setVersion(StreamVersion);
    stream.writeRawData(Magic.constData(), Magic.size());
    stream << settings;
    return data;
}

std::optional<VariantMapMap> SettingsValue::deserialize(const QByteArray &data)
{
    if (!data.startsWith(Magic)) {
        return std::nullopt;
    }
    QDataStream stream(data.mid(Magic.size()));
    stream.setVersion(StreamVersion);
    VariantMapMap settings;
    stream >> settings;
    if (stream.status() != QDataStream::Ok) {
        return std::nullopt;
    }
    return settings;
}
