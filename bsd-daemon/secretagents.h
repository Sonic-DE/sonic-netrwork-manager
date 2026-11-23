/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "authorizer.h"
#include "dbusobject.h"
#include "dbustypes.h"

#include <QDBusConnection>
#include <QDBusServiceWatcher>
#include <QMap>
#include <QObject>

#include <functional>
#include <memory>
#include <optional>

/*!
 * NetworkManager's AgentManager: the secret agents users' sessions register (the applet's keyring
 * integration), and the calls the daemon makes to them for secrets it doesn't keep itself.
 */
class SecretAgents : public QObject {
    Q_OBJECT

public:
    // GetSecrets flags, as NetworkManager defines them.
    enum Flag : uint {
        AllowInteraction = 0x1,
        RequestNew = 0x2,
    };

    SecretAgents(const QDBusConnection &bus, Authorizer *authorizer, QObject *parent = nullptr);
    ~SecretAgents() override;

    bool registerOnBus();

    using SecretsReply = std::function<void(const std::optional<VariantMapMap> &secrets, const QString &error)>;
    /*!
     * Asks the agents of the users the connection is for (all agents for a connection for
     * everyone), one after another, until one returns the setting's secrets. With onlySender, only
     * that bus name's agent is asked.
     */
    void getSecrets(const VariantMapMap &connection,
                    const QString &connectionPath,
                    const QString &setting,
                    const QStringList &hints,
                    uint flags,
                    const QString &onlySender,
                    SecretsReply done);
    // Hands the agent-owned secrets to the agent of the caller who set them.
    void saveSecrets(const VariantMapMap &connection, const QString &connectionPath, const QString &sender);
    // Tells every agent that may keep the connection's secrets to forget them.
    void deleteSecrets(const VariantMapMap &connection, const QString &connectionPath);
    // Whether an agent of a user the connection is for is registered, i.e. that user is logged in.
    bool hasAgentFor(const VariantMapMap &connection) const;

private:
    struct Agent {
        QString sender;
        QString identifier;
        uint uid = 0;
        QString user;
        uint capabilities = 0;
    };

    QDBusMessage registerAgent(const QDBusMessage &message, const QString &identifier, uint capabilities);
    QList<Agent> agentsFor(const VariantMapMap &connection) const;
    void ask(QList<Agent> agents,
             const VariantMapMap &connection,
             const QString &connectionPath,
             const QString &setting,
             const QStringList &hints,
             uint flags,
             SecretsReply done);
    QDBusMessage agentCall(const Agent &agent, const QString &method) const;

    QDBusConnection m_bus;
    Authorizer *m_authorizer;
    std::unique_ptr<DBusObject> m_object;
    QDBusServiceWatcher m_watcher;
    QMap<QString, Agent> m_agents;
};
