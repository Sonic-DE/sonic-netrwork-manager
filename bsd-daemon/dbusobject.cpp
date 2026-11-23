/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "dbusobject.h"

#include <QDBusMetaType>
#include <QDBusVariant>
#include <QMetaObject>

#include <Sonic/Logging/Log>

namespace {
const QString PropertiesInterface = QStringLiteral("org.freedesktop.DBus.Properties");
const QString IntrospectableInterface = QStringLiteral("org.freedesktop.DBus.Introspectable");
const QString PeerInterface = QStringLiteral("org.freedesktop.DBus.Peer");

const QString StandardInterfaces = QStringLiteral(
    "  <interface name=\"org.freedesktop.DBus.Properties\">\n"
    "    <method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/>"
    "<arg type=\"v\" direction=\"out\"/></method>\n"
    "    <method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method>\n"
    "    <method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/>"
    "<arg type=\"v\" direction=\"in\"/></method>\n"
    "    <signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal>\n"
    "  </interface>\n"
    "  <interface name=\"org.freedesktop.DBus.Introspectable\">\n"
    "    <method name=\"Introspect\"><arg type=\"s\" direction=\"out\"/></method>\n"
    "  </interface>\n"
    "  <interface name=\"org.freedesktop.DBus.Peer\">\n"
    "    <method name=\"Ping\"/>\n"
    "    <method name=\"GetMachineId\"><arg type=\"s\" direction=\"out\"/></method>\n"
    "  </interface>\n");

// Splits a D-Bus signature into its complete types.
QStringList splitSignature(const QString &signature)
{
    QStringList types;
    int start = 0;
    int depth = 0;
    for (int i = 0; i < signature.size(); ++i) {
        const QChar c = signature.at(i);
        if (c == u'(' || c == u'{') {
            ++depth;
        } else if (c == u')' || c == u'}') {
            --depth;
        }
        if (depth == 0 && c != u'a') {
            types.append(signature.mid(start, i - start + 1));
            start = i + 1;
        }
    }
    return types;
}

QString argumentsXml(const QString &signature, const QString &direction)
{
    QString xml;
    const QStringList types = splitSignature(signature);
    for (const QString &type : types) {
        xml += QStringLiteral("<arg type=\"%1\"").arg(type);
        if (!direction.isEmpty()) {
            xml += QStringLiteral(" direction=\"%1\"").arg(direction);
        }
        xml += QStringLiteral("/>");
    }
    return xml;
}
}

DBusObject::DBusObject(const QDBusConnection &bus, const QString &path, QObject *parent)
    : QDBusVirtualObject(parent)
    , m_bus(bus)
    , m_path(path)
{
}

DBusObject::~DBusObject()
{
    if (m_registered) {
        m_bus.unregisterObject(m_path);
    }
}

QString DBusObject::path() const
{
    return m_path;
}

QDBusObjectPath DBusObject::objectPath() const
{
    return QDBusObjectPath(m_path);
}

void DBusObject::set(const QString &interface, const QString &name, const QVariant &value)
{
    QVariant &current = m_interfaces[interface].properties[name];
    if (current.isValid() && current == value) {
        return;
    }
    current = value;
    if (!m_registered) {
        return;
    }
    m_changed[interface].insert(name, value);
    if (!m_flushQueued) {
        m_flushQueued = true;
        QMetaObject::invokeMethod(this, &DBusObject::flushChanges, Qt::QueuedConnection);
    }
}

QVariant DBusObject::value(const QString &interface, const QString &name) const
{
    return m_interfaces.value(interface).properties.value(name);
}

void DBusObject::setWritable(const QString &interface, const QString &name, Setter setter)
{
    m_interfaces[interface].setters.insert(name, std::move(setter));
}

void DBusObject::addMethod(const QString &interface, const QString &name, const QString &in, const QString &out, Method method)
{
    m_interfaces[interface].methods.insert(name, MethodEntry{in, out, std::move(method)});
}

void DBusObject::addSignal(const QString &interface, const QString &name, const QString &signature)
{
    m_interfaces[interface].signalSignatures.insert(name, signature);
}

void DBusObject::emitSignal(const QString &interface, const QString &name, const QVariantList &arguments)
{
    // Property changes made before the signal go out first, so clients see them in order.
    flushChanges();
    QDBusMessage signal = QDBusMessage::createSignal(m_path, interface, name);
    signal.setArguments(arguments);
    m_bus.send(signal);
}

bool DBusObject::registerOnBus()
{
    m_registered = m_bus.registerVirtualObject(m_path, this);
    if (!m_registered) {
        sonicWarning() << "Couldn't register" << m_path << "on the bus";
    }
    return m_registered;
}

QString DBusObject::introspect(const QString &path) const
{
    Q_UNUSED(path)
    QString xml = QStringLiteral(
        "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n"
        "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n");
    xml += StandardInterfaces;
    for (auto it = m_interfaces.cbegin(); it != m_interfaces.cend(); ++it) {
        xml += QStringLiteral("  <interface name=\"%1\">\n").arg(it.key());
        const Interface &interface = it.value();
        for (auto method = interface.methods.cbegin(); method != interface.methods.cend(); ++method) {
            xml += QStringLiteral("    <method name=\"%1\">%2%3</method>\n")
                       .arg(method.key(), argumentsXml(method->in, QStringLiteral("in")), argumentsXml(method->out, QStringLiteral("out")));
        }
        for (auto signal = interface.signalSignatures.cbegin(); signal != interface.signalSignatures.cend(); ++signal) {
            xml += QStringLiteral("    <signal name=\"%1\">%2</signal>\n").arg(signal.key(), argumentsXml(signal.value(), QString()));
        }
        for (auto property = interface.properties.cbegin(); property != interface.properties.cend(); ++property) {
            xml += QStringLiteral("    <property name=\"%1\" type=\"%2\" access=\"%3\"/>\n")
                       .arg(property.key(),
                            QString::fromLatin1(QDBusMetaType::typeToSignature(property->metaType())),
                            interface.setters.contains(property.key()) ? QStringLiteral("readwrite") : QStringLiteral("read"));
        }
        xml += QStringLiteral("  </interface>\n");
    }
    xml += QStringLiteral("</node>\n");
    return xml;
}

bool DBusObject::handleMessage(const QDBusMessage &message, const QDBusConnection &connection)
{
    Q_UNUSED(connection)
    // QtDBus may call this from its own thread; the object's state is only touched in its own thread.
    message.setDelayedReply(true);
    QMetaObject::invokeMethod(
        this,
        [this, message] {
            dispatch(message);
        },
        Qt::QueuedConnection);
    return true;
}

void DBusObject::dispatch(const QDBusMessage &message)
{
    const QDBusMessage reply = handle(message);
    if (reply.type() != QDBusMessage::InvalidMessage && message.isReplyRequired()) {
        m_bus.send(reply);
    }
}

QDBusMessage DBusObject::handle(const QDBusMessage &message)
{
    const QString interfaceName = message.interface();
    const QString member = message.member();

    if (interfaceName == PropertiesInterface) {
        return handleProperties(message);
    }
    if ((interfaceName.isEmpty() || interfaceName == IntrospectableInterface) && member == QLatin1String("Introspect")) {
        return message.createReply(introspect(m_path));
    }
    if ((interfaceName.isEmpty() || interfaceName == PeerInterface) && member == QLatin1String("Ping")) {
        return message.createReply();
    }

    for (auto it = m_interfaces.cbegin(); it != m_interfaces.cend(); ++it) {
        if (!interfaceName.isEmpty() && it.key() != interfaceName) {
            continue;
        }
        const auto method = it->methods.constFind(member);
        if (method == it->methods.cend()) {
            continue;
        }
        if (message.signature() != method->in) {
            return message.createErrorReply(QDBusError::InvalidArgs, QStringLiteral("%1 takes (%2), not (%3)").arg(member, method->in, message.signature()));
        }
        return method->method(message);
    }
    return message.createErrorReply(QDBusError::UnknownMethod, QStringLiteral("No method %1 on %2").arg(member, interfaceName));
}

QDBusMessage DBusObject::handleProperties(const QDBusMessage &message)
{
    const QString member = message.member();
    const QVariantList arguments = message.arguments();
    const QString interfaceName = arguments.value(0).toString();
    const auto interface = m_interfaces.constFind(interfaceName);

    if (member == QLatin1String("GetAll") && message.signature() == QLatin1String("s")) {
        if (interface == m_interfaces.cend()) {
            return message.createErrorReply(QDBusError::UnknownInterface, QStringLiteral("No interface %1").arg(interfaceName));
        }
        QVariantMap all;
        for (auto it = interface->properties.cbegin(); it != interface->properties.cend(); ++it) {
            all.insert(it.key(), it.value());
        }
        return message.createReply(QVariant::fromValue(all));
    }

    const bool get = member == QLatin1String("Get") && message.signature() == QLatin1String("ss");
    const bool set = member == QLatin1String("Set") && message.signature() == QLatin1String("ssv");
    if (!get && !set) {
        return message.createErrorReply(QDBusError::UnknownMethod, QStringLiteral("No method %1 on %2").arg(member, PropertiesInterface));
    }

    const QString name = arguments.value(1).toString();
    if (interface == m_interfaces.cend()) {
        return message.createErrorReply(QDBusError::UnknownInterface, QStringLiteral("No interface %1").arg(interfaceName));
    }
    const auto property = interface->properties.constFind(name);
    if (property == interface->properties.cend()) {
        return message.createErrorReply(QDBusError::UnknownProperty, QStringLiteral("No property %1 on %2").arg(name, interfaceName));
    }
    if (get) {
        return message.createReply(QVariant::fromValue(QDBusVariant(property.value())));
    }

    const auto setter = interface->setters.constFind(name);
    if (setter == interface->setters.cend()) {
        return message.createErrorReply(QDBusError::PropertyReadOnly, QStringLiteral("%1 is read-only").arg(name));
    }
    return setter.value()(message, arguments.value(2).value<QDBusVariant>().variant());
}

void DBusObject::flushChanges()
{
    m_flushQueued = false;
    const QMap<QString, QVariantMap> changed = std::exchange(m_changed, {});
    for (auto it = changed.cbegin(); it != changed.cend(); ++it) {
        QDBusMessage signal = QDBusMessage::createSignal(m_path, PropertiesInterface, QStringLiteral("PropertiesChanged"));
        signal << it.key() << it.value() << QStringList();
        m_bus.send(signal);
    }
}
