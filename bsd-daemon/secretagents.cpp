/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "secretagents.h"

#include "secrets.h"
#include "settingsvalue.h"

#include <QDBusPendingCallWatcher>

#include <Sonic/Logging/Log>

#include <nm-dbus-interface.h>

namespace {
const QString AgentManagerPath = QStringLiteral(NM_DBUS_PATH_AGENT_MANAGER);
const QString AgentManagerInterface = QStringLiteral(NM_DBUS_INTERFACE_AGENT_MANAGER);
const QString AgentPath = QStringLiteral(NM_DBUS_PATH_SECRET_AGENT);
const QString AgentInterface = QStringLiteral(NM_DBUS_INTERFACE_SECRET_AGENT);
const QString FailedError = QStringLiteral("org.freedesktop.NetworkManager.Failed");
const QString InvalidIdentifierError = QStringLiteral("org.freedesktop.NetworkManager.AgentManager.InvalidIdentifier");
const QString NotRegisteredError = QStringLiteral("org.freedesktop.NetworkManager.AgentManager.NotRegistered");
const QString UserCanceledError = QStringLiteral("org.freedesktop.NetworkManager.SecretAgent.UserCanceled");
// Long enough for the user to type a password.
constexpr int InteractiveTimeoutMs = 2 * 60 * 1000;
constexpr int QuietTimeoutMs = 10 * 1000;

QStringList permittedUsers(const VariantMapMap &connection)
{
    QStringList users;
    const QStringList permissions = connection.value(QStringLiteral("connection")).value(QStringLiteral("permissions")).toStringList();
    for (const QString &permission : permissions) {
        if (permission.startsWith(QLatin1String("user:"))) {
            users.append(permission.section(u':', 1, 1));
        }
    }
    return users;
}
}

SecretAgents::SecretAgents(const QDBusConnection &bus, Authorizer *authorizer, QObject *parent)
    : QObject(parent)
    , m_bus(bus)
    , m_authorizer(authorizer)
    , m_object(std::make_unique<DBusObject>(bus, AgentManagerPath))
    , m_watcher(QString(), bus, QDBusServiceWatcher::WatchForUnregistration)
{
    const QString &i = AgentManagerInterface;
    m_object->addMethod(i, QStringLiteral("Register"), QStringLiteral("s"), QString(), [this](const QDBusMessage &message) {
        return registerAgent(message, message.arguments().value(0).toString(), 0);
    });
    m_object->addMethod(i, QStringLiteral("RegisterWithCapabilities"), QStringLiteral("su"), QString(), [this](const QDBusMessage &message) {
        const QVariantList arguments = message.arguments();
        return registerAgent(message, arguments.value(0).toString(), arguments.value(1).toUInt());
    });
    m_object->addMethod(i, QStringLiteral("Unregister"), QString(), QString(), [this](const QDBusMessage &message) {
        if (!m_agents.remove(message.service())) {
            return message.createErrorReply(NotRegisteredError, QStringLiteral("Caller is not registered as an Agent"));
        }
        m_watcher.removeWatchedService(message.service());
        return message.createReply();
    });

    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, [this](const QString &sender) {
        m_watcher.removeWatchedService(sender);
        if (m_agents.remove(sender)) {
            sonicDebug() << "Secret agent" << sender << "left the bus";
        }
    });
}

SecretAgents::~SecretAgents() = default;

bool SecretAgents::registerOnBus()
{
    return m_object->registerOnBus();
}

QDBusMessage SecretAgents::registerAgent(const QDBusMessage &message, const QString &identifier, uint capabilities)
{
    if (identifier.size() < 3 || identifier.size() > 255 || identifier.contains(u'/')) {
        return message.createErrorReply(InvalidIdentifierError, QStringLiteral("Invalid agent identifier"));
    }
    const std::optional<uint> uid = m_authorizer->uid(message.service());
    if (!uid) {
        return message.createErrorReply(FailedError, QStringLiteral("Couldn't find the caller's user"));
    }
    m_agents.insert(message.service(), Agent{message.service(), identifier, *uid, m_authorizer->userName(message.service()), capabilities});
    m_watcher.addWatchedService(message.service());
    sonicDebug() << "Secret agent" << identifier << "registered by" << message.service() << "for uid" << *uid;
    return message.createReply();
}

QList<SecretAgents::Agent> SecretAgents::agentsFor(const VariantMapMap &connection) const
{
    const QStringList users = permittedUsers(connection);
    QList<Agent> agents;
    for (const Agent &agent : m_agents) {
        if (users.isEmpty() || users.contains(agent.user)) {
            agents.append(agent);
        }
    }
    return agents;
}

bool SecretAgents::hasAgentFor(const VariantMapMap &connection) const
{
    return !agentsFor(connection).isEmpty();
}

QDBusMessage SecretAgents::agentCall(const Agent &agent, const QString &method) const
{
    return QDBusMessage::createMethodCall(agent.sender, AgentPath, AgentInterface, method);
}

void SecretAgents::getSecrets(const VariantMapMap &connection,
                              const QString &connectionPath,
                              const QString &setting,
                              const QStringList &hints,
                              uint flags,
                              const QString &onlySender,
                              SecretsReply done)
{
    QList<Agent> agents = agentsFor(connection);
    if (!onlySender.isEmpty()) {
        agents.removeIf([&onlySender](const Agent &agent) {
            return agent.sender != onlySender;
        });
    }
    ask(agents, Secrets::removed(connection), connectionPath, setting, hints, flags, std::move(done));
}

void SecretAgents::ask(QList<Agent> agents,
                       const VariantMapMap &connection,
                       const QString &connectionPath,
                       const QString &setting,
                       const QStringList &hints,
                       uint flags,
                       SecretsReply done)
{
    if (agents.isEmpty()) {
        done(std::nullopt, QStringLiteral("No secret agent could provide the secrets"));
        return;
    }
    const Agent agent = agents.takeFirst();
    QDBusMessage call = agentCall(agent, QStringLiteral("GetSecrets"));
    call << QVariant::fromValue(connection) << QVariant::fromValue(QDBusObjectPath(connectionPath)) << setting << hints << flags;
    const int timeout = flags & AllowInteraction ? InteractiveTimeoutMs : QuietTimeoutMs;

    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(call, timeout), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, agents, connection, connectionPath, setting, hints, flags, done] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        if (reply.type() == QDBusMessage::ErrorMessage) {
            // The user said no: no other agent is asked.
            if (reply.errorName() == UserCanceledError) {
                done(std::nullopt, reply.errorMessage());
                return;
            }
            sonicDebug() << "Secret agent couldn't provide secrets:" << reply.errorName() << reply.errorMessage();
            ask(agents, connection, connectionPath, setting, hints, flags, done);
            return;
        }
        QString error;
        const std::optional<VariantMapMap> secrets = SettingsValue::fromArgument(reply.arguments().value(0), &error);
        if (!secrets || secrets->value(setting).isEmpty()) {
            ask(agents, connection, connectionPath, setting, hints, flags, done);
            return;
        }
        done(secrets, QString());
    });
}

void SecretAgents::saveSecrets(const VariantMapMap &connection, const QString &connectionPath, const QString &sender)
{
    const auto agent = m_agents.constFind(sender);
    const VariantMapMap secrets = Secrets::agentOwned(connection);
    if (agent == m_agents.cend() || secrets.isEmpty()) {
        return;
    }
    QDBusMessage call = agentCall(*agent, QStringLiteral("SaveSecrets"));
    call << QVariant::fromValue(Secrets::merged(Secrets::removed(connection), secrets)) << QVariant::fromValue(QDBusObjectPath(connectionPath));
    m_bus.call(call, QDBus::NoBlock);
}

void SecretAgents::deleteSecrets(const VariantMapMap &connection, const QString &connectionPath)
{
    if (!Secrets::hasAgentOwned(connection, QString())) {
        return;
    }
    const QList<Agent> agents = agentsFor(connection);
    for (const Agent &agent : agents) {
        QDBusMessage call = agentCall(agent, QStringLiteral("DeleteSecrets"));
        call << QVariant::fromValue(Secrets::removed(connection)) << QVariant::fromValue(QDBusObjectPath(connectionPath));
        m_bus.call(call, QDBus::NoBlock);
    }
}
