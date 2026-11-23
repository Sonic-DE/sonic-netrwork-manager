/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "authorizer.h"
#include "dbusobject.h"
#include "dbustypes.h"

#include <QDBusConnection>
#include <QObject>

#include <functional>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

class SecretAgents;

/*!
 * NetworkManager's Settings object and its connections: the daemon's own store, connections made
 * from /etc/rc.conf, and who may read and change them.
 */
class SettingsService : public QObject {
    Q_OBJECT

public:
    struct Connection {
        // With the secrets the system owns; agent-owned secrets are never kept.
        VariantMapMap settings;
        bool unsaved = false;
        // Made from a system configuration file (/etc/rc.conf or wpa_supplicant.conf), named by
        // filename. Changing one made from rc.conf changes rc.conf.
        bool generated = false;
        QString filename;
        quint64 version = 1;
        std::unique_ptr<DBusObject> object;

        QString uuid() const;
        QString id() const;
        QString type() const;
        QString interfaceName() const;
        QString path() const;
    };

    SettingsService(const QDBusConnection &bus, Authorizer *authorizer, const QString &storeDirectory, QObject *parent = nullptr);
    ~SettingsService() override;

    bool registerOnBus();
    // Reads the stored connections; ones already loaded are updated, removed files dropped.
    void load();
    // Replaces the connections made from one configuration file.
    void setGenerated(const QString &filename, const QList<VariantMapMap> &connections);
    // Where agent-owned secrets go and come from.
    void setSecretAgents(SecretAgents *agents);

    std::vector<const Connection *> connections() const;
    const Connection *findByUuid(const QString &uuid) const;
    const Connection *findByPath(const QString &path) const;
    // An error reply when the connection's permissions hide it from the caller.
    std::optional<QDBusMessage> checkAccess(const QDBusMessage &message, const VariantMapMap &settings) const;

    // Writes an interface's configuration to rc.conf, or removes it when there are no settings;
    // done gets an error text, empty on success.
    using RcConfWriter =
        std::function<void(const QString &interface, const std::optional<VariantMapMap> &settings, std::function<void(const QString &error)> done)>;
    void setRcConfWriter(RcConfWriter writer);

    // Validates and authorizes settings for a new connection the way AddConnection does, then
    // adds it and calls done with its path, or with the error reply for message.
    void addForCaller(const QDBusMessage &message,
                      const VariantMapMap &settings,
                      bool toDisk,
                      std::function<void(const QString &path, const QDBusMessage &error)> done);

Q_SIGNALS:
    // A connection was added, removed or changed.
    void connectionsChanged();
    // ReloadConnections was called; the daemon reads rc.conf again.
    void reloadRequested();

private:
    using Reply = std::function<QDBusMessage()>;

    void setUpSettings();
    // generatedFrom names the configuration file a generated connection comes from.
    Connection &addConnection(const VariantMapMap &settings, bool unsaved, const QString &generatedFrom);
    void setUpConnectionObject(Connection &connection);
    void updateConnectionProperties(Connection &connection);
    void removeConnection(const QString &path);
    Connection *find(const QString &path);
    bool save(Connection &connection, QString *error);
    void publishConnections();

    // Checks the caller with polkit, then replies with what allowed() returns, unless that is no
    // message: then allowed() replies itself. Returns no message: the reply is sent later.
    QDBusMessage authorize(const QDBusMessage &message, const QString &action, Reply allowed);
    QDBusMessage add(const QDBusMessage &message, bool toDisk, bool withResults);
    QDBusMessage update(const QDBusMessage &message, const QString &path, const QVariant &argument, std::optional<bool> toDisk, bool withResults);
    QDBusMessage modifyConnection(const QDBusMessage &message, const QString &path, std::function<QDBusMessage(Connection &)> change);
    // The settings, or an error reply for the message.
    std::variant<VariantMapMap, QDBusMessage> parse(const QDBusMessage &message, const QVariant &argument) const;
    std::optional<QDBusMessage> validate(const QDBusMessage &message, const VariantMapMap &settings) const;
    QString modifyAction(const QDBusMessage &message, const VariantMapMap &settings) const;
    // Changes rc.conf for a connection made from it, then replies to message.
    QDBusMessage writeRcConf(const QDBusMessage &message, const Connection &connection, const std::optional<VariantMapMap> &settings, bool withResults);

    QDBusConnection m_bus;
    RcConfWriter m_rcConfWriter;
    SecretAgents *m_agents = nullptr;
    Authorizer *m_authorizer;
    QString m_storeDirectory;
    bool m_registered = false;
    uint m_nextPath = 1;
    std::unique_ptr<DBusObject> m_settings;
    std::vector<std::unique_ptr<Connection>> m_connections;
};
