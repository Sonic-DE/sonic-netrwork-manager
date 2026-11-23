/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusVirtualObject>
#include <QMap>
#include <QVariant>

#include <functional>

/*!
 * One object on the bus: its interfaces with their properties, methods and signals, and
 * org.freedesktop.DBus.Properties with PropertiesChanged for every change.
 */
class DBusObject : public QDBusVirtualObject {
    Q_OBJECT

public:
    // Returns the reply, or an invalid QDBusMessage when the handler sends the reply itself later.
    using Method = std::function<QDBusMessage(const QDBusMessage &message)>;
    using Setter = std::function<QDBusMessage(const QDBusMessage &message, const QVariant &value)>;

    DBusObject(const QDBusConnection &bus, const QString &path, QObject *parent = nullptr);
    ~DBusObject() override;

    QString path() const;
    QDBusObjectPath objectPath() const;

    void set(const QString &interface, const QString &name, const QVariant &value);
    QVariant value(const QString &interface, const QString &name) const;
    void setWritable(const QString &interface, const QString &name, Setter setter);
    void addMethod(const QString &interface, const QString &name, const QString &in, const QString &out, Method method);
    void addSignal(const QString &interface, const QString &name, const QString &signature);
    void emitSignal(const QString &interface, const QString &name, const QVariantList &arguments = {});

    bool registerOnBus();

    QString introspect(const QString &path) const override;
    bool handleMessage(const QDBusMessage &message, const QDBusConnection &connection) override;

private:
    struct MethodEntry {
        QString in;
        QString out;
        Method method;
    };
    struct Interface {
        QMap<QString, QVariant> properties;
        QMap<QString, Setter> setters;
        QMap<QString, MethodEntry> methods;
        QMap<QString, QString> signalSignatures;
    };

    void dispatch(const QDBusMessage &message);
    QDBusMessage handle(const QDBusMessage &message);
    QDBusMessage handleProperties(const QDBusMessage &message);
    void flushChanges();

    QDBusConnection m_bus;
    QString m_path;
    bool m_registered = false;
    bool m_flushQueued = false;
    QMap<QString, Interface> m_interfaces;
    QMap<QString, QVariantMap> m_changed;
};
