/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "settingsservice.h"

#include "secretagents.h"
#include "secrets.h"
#include "settingsvalue.h"

#include <QDir>
#include <QFile>
#include <QSaveFile>
#include <QSysInfo>
#include <QUuid>

#include <Sonic/Logging/Log>

#include <nm-dbus-interface.h>

namespace {
const QString SettingsPath = QStringLiteral(NM_DBUS_PATH_SETTINGS);
const QString SettingsInterface = QStringLiteral(NM_DBUS_INTERFACE_SETTINGS);
const QString ConnectionInterface = QStringLiteral(NM_DBUS_INTERFACE_SETTINGS_CONNECTION);
const QString RcConfFile = QStringLiteral("/etc/rc.conf");

const QString FailedError = QStringLiteral("org.freedesktop.NetworkManager.Settings.Failed");
const QString PermissionDeniedError = QStringLiteral("org.freedesktop.NetworkManager.Settings.PermissionDenied");
const QString NotSupportedError = QStringLiteral("org.freedesktop.NetworkManager.Settings.NotSupported");
const QString InvalidConnectionError = QStringLiteral("org.freedesktop.NetworkManager.Settings.InvalidConnection");
const QString UuidExistsError = QStringLiteral("org.freedesktop.NetworkManager.Settings.UuidExists");
const QString InvalidArgumentsError = QStringLiteral("org.freedesktop.NetworkManager.Settings.InvalidArguments");
const QString VersionIdMismatchError = QStringLiteral("org.freedesktop.NetworkManager.Settings.VersionIdMismatch");
const QString MissingSettingError = QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection.MissingSetting");
const QString MissingPropertyError = QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection.MissingProperty");
const QString InvalidPropertyError = QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection.InvalidProperty");

const QString ModifyOwn = QStringLiteral("org.freedesktop.NetworkManager.settings.modify.own");
const QString ModifySystem = QStringLiteral("org.freedesktop.NetworkManager.settings.modify.system");
const QString Reload = QStringLiteral("org.freedesktop.NetworkManager.reload");

constexpr uint Update2InMemoryFlags =
    NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY | NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY_DETACHED | NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY_ONLY;

QString connectionValue(const VariantMapMap &settings, const QString &key)
{
    return settings.value(QStringLiteral("connection")).value(key).toString();
}

// The users a connection's permissions name; empty when it is for everyone.
QStringList permittedUsers(const VariantMapMap &settings)
{
    QStringList users;
    const QStringList permissions = settings.value(QStringLiteral("connection")).value(QStringLiteral("permissions")).toStringList();
    for (const QString &permission : permissions) {
        // "user:<name>:", the trailing field being reserved.
        users.append(permission.startsWith(QLatin1String("user:")) ? permission.section(u':', 1, 1) : QString());
    }
    return users;
}
}

QString SettingsService::Connection::uuid() const
{
    return connectionValue(settings, QStringLiteral("uuid"));
}

QString SettingsService::Connection::id() const
{
    return connectionValue(settings, QStringLiteral("id"));
}

QString SettingsService::Connection::type() const
{
    return connectionValue(settings, QStringLiteral("type"));
}

QString SettingsService::Connection::interfaceName() const
{
    return connectionValue(settings, QStringLiteral("interface-name"));
}

QString SettingsService::Connection::path() const
{
    return object->path();
}

SettingsService::SettingsService(const QDBusConnection &bus, Authorizer *authorizer, const QString &storeDirectory, QObject *parent)
    : QObject(parent)
    , m_bus(bus)
    , m_authorizer(authorizer)
    , m_storeDirectory(storeDirectory)
{
    SettingsValue::registerTypes();
    setUpSettings();
}

SettingsService::~SettingsService() = default;

bool SettingsService::registerOnBus()
{
    bool registered = m_settings->registerOnBus();
    for (const auto &connection : m_connections) {
        registered = registered && connection->object->registerOnBus();
    }
    m_registered = registered;
    return registered;
}

std::vector<const SettingsService::Connection *> SettingsService::connections() const
{
    std::vector<const Connection *> result;
    for (const auto &connection : m_connections) {
        result.push_back(connection.get());
    }
    return result;
}

const SettingsService::Connection *SettingsService::findByUuid(const QString &uuid) const
{
    for (const auto &connection : m_connections) {
        if (connection->uuid() == uuid) {
            return connection.get();
        }
    }
    return nullptr;
}

const SettingsService::Connection *SettingsService::findByPath(const QString &path) const
{
    for (const auto &connection : m_connections) {
        if (connection->path() == path) {
            return connection.get();
        }
    }
    return nullptr;
}

void SettingsService::setRcConfWriter(RcConfWriter writer)
{
    m_rcConfWriter = std::move(writer);
}

SettingsService::Connection *SettingsService::find(const QString &path)
{
    for (const auto &connection : m_connections) {
        if (connection->path() == path) {
            return connection.get();
        }
    }
    return nullptr;
}

void SettingsService::setUpSettings()
{
    m_settings = std::make_unique<DBusObject>(m_bus, SettingsPath);
    DBusObject &settings = *m_settings;
    const QString &i = SettingsInterface;

    settings.set(i, QStringLiteral("Connections"), QVariant::fromValue(ObjectPathList()));
    settings.set(i, QStringLiteral("Hostname"), QSysInfo::machineHostName());
    settings.set(i, QStringLiteral("CanModify"), true);

    settings.addMethod(i, QStringLiteral("ListConnections"), QString(), QStringLiteral("ao"), [this](const QDBusMessage &message) {
        return message.createReply(m_settings->value(SettingsInterface, QStringLiteral("Connections")));
    });
    settings.addMethod(i, QStringLiteral("GetConnectionByUuid"), QStringLiteral("s"), QStringLiteral("o"), [this](const QDBusMessage &message) {
        const Connection *connection = findByUuid(message.arguments().value(0).toString());
        if (!connection) {
            return message.createErrorReply(InvalidConnectionError, QStringLiteral("No connection with the UUID was found."));
        }
        return message.createReply(QVariant::fromValue(connection->object->objectPath()));
    });
    settings.addMethod(i, QStringLiteral("AddConnection"), QStringLiteral("a{sa{sv}}"), QStringLiteral("o"), [this](const QDBusMessage &message) {
        return add(message, true, false);
    });
    settings.addMethod(i, QStringLiteral("AddConnectionUnsaved"), QStringLiteral("a{sa{sv}}"), QStringLiteral("o"), [this](const QDBusMessage &message) {
        return add(message, false, false);
    });
    settings.addMethod(i, QStringLiteral("AddConnection2"), QStringLiteral("a{sa{sv}}ua{sv}"), QStringLiteral("oa{sv}"), [this](const QDBusMessage &message) {
        const uint flags = message.arguments().value(1).toUInt();
        const uint storage = flags & (NM_SETTINGS_ADD_CONNECTION2_FLAG_TO_DISK | NM_SETTINGS_ADD_CONNECTION2_FLAG_IN_MEMORY);
        const uint known =
            NM_SETTINGS_ADD_CONNECTION2_FLAG_TO_DISK | NM_SETTINGS_ADD_CONNECTION2_FLAG_IN_MEMORY | NM_SETTINGS_ADD_CONNECTION2_FLAG_BLOCK_AUTOCONNECT;
        if ((flags & ~known) || (storage != NM_SETTINGS_ADD_CONNECTION2_FLAG_TO_DISK && storage != NM_SETTINGS_ADD_CONNECTION2_FLAG_IN_MEMORY)) {
            return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Exactly one of the to-disk and in-memory flags is needed"));
        }
        const QVariantMap arguments = qdbus_cast<QVariantMap>(message.arguments().value(2));
        for (auto it = arguments.cbegin(); it != arguments.cend(); ++it) {
            if (it.key() != QLatin1String("plugin")) {
                return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Unsupported argument %1").arg(it.key()));
            }
        }
        return add(message, storage == NM_SETTINGS_ADD_CONNECTION2_FLAG_TO_DISK, true);
    });
    settings.addMethod(i, QStringLiteral("ReloadConnections"), QString(), QStringLiteral("b"), [this](const QDBusMessage &message) {
        return authorize(message, Reload, [this, message] {
            load();
            Q_EMIT reloadRequested();
            return message.createReply(true);
        });
    });
    const DBusObject::Method notSupported = [](const QDBusMessage &message) {
        return message.createErrorReply(NotSupportedError, QStringLiteral("%1 isn't supported on this system").arg(message.member()));
    };
    settings.addMethod(i, QStringLiteral("LoadConnections"), QStringLiteral("as"), QStringLiteral("bas"), notSupported);
    settings.addMethod(i, QStringLiteral("SaveHostname"), QStringLiteral("s"), QString(), notSupported);

    settings.addSignal(i, QStringLiteral("NewConnection"), QStringLiteral("o"));
    settings.addSignal(i, QStringLiteral("ConnectionRemoved"), QStringLiteral("o"));
}

SettingsService::Connection &SettingsService::addConnection(const VariantMapMap &settings, bool unsaved, const QString &generatedFrom)
{
    auto connection = std::make_unique<Connection>();
    connection->settings = settings;
    connection->unsaved = unsaved;
    connection->generated = !generatedFrom.isEmpty();
    connection->filename = generatedFrom;
    connection->object = std::make_unique<DBusObject>(m_bus, QStringLiteral("/org/freedesktop/NetworkManager/Settings/%1").arg(m_nextPath++));
    setUpConnectionObject(*connection);
    Connection &added = *connection;
    m_connections.push_back(std::move(connection));

    sonicDebug() << "Connection" << added.id() << added.uuid() << "at" << added.path();
    if (m_registered) {
        added.object->registerOnBus();
        publishConnections();
        m_settings->emitSignal(SettingsInterface, QStringLiteral("NewConnection"), {QVariant::fromValue(added.object->objectPath())});
    } else {
        publishConnections();
    }
    Q_EMIT connectionsChanged();
    return added;
}

void SettingsService::removeConnection(const QString &path)
{
    const auto it = std::find_if(m_connections.begin(), m_connections.end(), [&path](const auto &connection) {
        return connection->path() == path;
    });
    if (it == m_connections.end()) {
        return;
    }
    std::unique_ptr<Connection> connection = std::move(*it);
    m_connections.erase(it);
    sonicDebug() << "Connection" << connection->id() << "removed";
    if (m_registered) {
        connection->object->emitSignal(ConnectionInterface, QStringLiteral("Removed"));
        m_settings->emitSignal(SettingsInterface, QStringLiteral("ConnectionRemoved"), {QVariant::fromValue(connection->object->objectPath())});
    }
    publishConnections();
    Q_EMIT connectionsChanged();
}

void SettingsService::publishConnections()
{
    ObjectPathList paths;
    for (const auto &connection : m_connections) {
        paths.append(connection->object->objectPath());
    }
    m_settings->set(SettingsInterface, QStringLiteral("Connections"), QVariant::fromValue(paths));
}

void SettingsService::updateConnectionProperties(Connection &connection)
{
    uint flags = NM_SETTINGS_CONNECTION_FLAG_NONE;
    if (connection.unsaved) {
        flags |= NM_SETTINGS_CONNECTION_FLAG_UNSAVED;
    }
    if (connection.generated) {
        flags |= NM_SETTINGS_CONNECTION_FLAG_NM_GENERATED;
    }
    DBusObject &object = *connection.object;
    object.set(ConnectionInterface, QStringLiteral("Unsaved"), connection.unsaved);
    object.set(ConnectionInterface, QStringLiteral("Flags"), flags);
    object.set(ConnectionInterface, QStringLiteral("Filename"), connection.filename);
    object.set(ConnectionInterface, QStringLiteral("VersionId"), qulonglong(connection.version));
}

void SettingsService::setUpConnectionObject(Connection &connection)
{
    DBusObject &object = *connection.object;
    const QString path = object.path();
    const QString &i = ConnectionInterface;
    updateConnectionProperties(connection);

    object.addMethod(i, QStringLiteral("GetSettings"), QString(), QStringLiteral("a{sa{sv}}"), [this, path](const QDBusMessage &message) {
        const Connection *connection = find(path);
        if (!connection) {
            return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
        }
        if (const auto denied = checkAccess(message, connection->settings)) {
            return *denied;
        }
        return message.createReply(QVariant::fromValue(Secrets::removed(connection->settings)));
    });
    object.addMethod(i, QStringLiteral("GetSecrets"), QStringLiteral("s"), QStringLiteral("a{sa{sv}}"), [this, path](const QDBusMessage &message) {
        const Connection *connection = find(path);
        if (!connection) {
            return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
        }
        if (const auto denied = checkAccess(message, connection->settings)) {
            return *denied;
        }
        const QString setting = message.arguments().value(0).toString();
        return authorize(message, modifyAction(message, connection->settings), [this, message, path, setting] {
            const Connection *connection = find(path);
            if (!connection) {
                return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
            }
            const VariantMapMap kept = Secrets::only(connection->settings, setting);
            if (!m_agents || !Secrets::hasAgentOwned(connection->settings, setting)) {
                return message.createReply(QVariant::fromValue(kept));
            }
            // The rest is in the caller's own keyring, through its agent, without asking the user.
            m_agents->getSecrets(connection->settings,
                                 path,
                                 setting,
                                 {},
                                 0,
                                 message.service(),
                                 [this, message, kept, setting](const std::optional<VariantMapMap> &secrets, const QString &) {
                                     const VariantMapMap all = secrets ? Secrets::only(Secrets::merged(kept, *secrets), setting) : kept;
                                     if (message.isReplyRequired()) {
                                         m_bus.send(message.createReply(QVariant::fromValue(all)));
                                     }
                                 });
            return QDBusMessage();
        });
    });
    object.addMethod(i, QStringLiteral("Update"), QStringLiteral("a{sa{sv}}"), QString(), [this, path](const QDBusMessage &message) {
        return update(message, path, message.arguments().value(0), true, false);
    });
    object.addMethod(i, QStringLiteral("UpdateUnsaved"), QStringLiteral("a{sa{sv}}"), QString(), [this, path](const QDBusMessage &message) {
        return update(message, path, message.arguments().value(0), false, false);
    });
    object.addMethod(i, QStringLiteral("Update2"), QStringLiteral("a{sa{sv}}ua{sv}"), QStringLiteral("a{sv}"), [this, path](const QDBusMessage &message) {
        const uint flags = message.arguments().value(1).toUInt();
        const uint known =
            NM_SETTINGS_UPDATE2_FLAG_TO_DISK | Update2InMemoryFlags | NM_SETTINGS_UPDATE2_FLAG_BLOCK_AUTOCONNECT | NM_SETTINGS_UPDATE2_FLAG_NO_REAPPLY;
        if ((flags & ~known) || ((flags & NM_SETTINGS_UPDATE2_FLAG_TO_DISK) && (flags & Update2InMemoryFlags))) {
            return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Unsupported flags %1").arg(flags));
        }
        const QVariantMap arguments = qdbus_cast<QVariantMap>(message.arguments().value(2));
        for (auto it = arguments.cbegin(); it != arguments.cend(); ++it) {
            if (it.key() == QLatin1String("version-id")) {
                const Connection *connection = find(path);
                if (connection && it.value().toULongLong() != connection->version) {
                    return message.createErrorReply(VersionIdMismatchError, QStringLiteral("The connection was changed in the meantime"));
                }
            } else if (it.key() != QLatin1String("plugin")) {
                return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Unsupported argument %1").arg(it.key()));
            }
        }
        std::optional<bool> toDisk;
        if (flags & NM_SETTINGS_UPDATE2_FLAG_TO_DISK) {
            toDisk = true;
        } else if (flags & Update2InMemoryFlags) {
            toDisk = false;
        }
        return update(message, path, message.arguments().value(0), toDisk, true);
    });
    object.addMethod(i, QStringLiteral("Save"), QString(), QString(), [this, path](const QDBusMessage &message) {
        return modifyConnection(message, path, [this, message](Connection &connection) {
            QString error;
            if (!connection.generated && connection.unsaved && !save(connection, &error)) {
                return message.createErrorReply(FailedError, error);
            }
            return message.createReply();
        });
    });
    object.addMethod(i, QStringLiteral("Delete"), QString(), QString(), [this, path](const QDBusMessage &message) {
        return modifyConnection(message, path, [this, message, path](Connection &connection) {
            if (connection.generated) {
                return writeRcConf(message, connection, std::nullopt, false);
            }
            if (!connection.filename.isEmpty() && !QFile::remove(connection.filename)) {
                sonicWarning() << "Couldn't remove" << connection.filename;
            }
            if (m_agents) {
                m_agents->deleteSecrets(connection.settings, path);
            }
            removeConnection(path);
            return message.createReply();
        });
    });
    object.addMethod(i, QStringLiteral("ClearSecrets"), QString(), QString(), [this, path](const QDBusMessage &message) {
        return modifyConnection(message, path, [this, message](Connection &connection) {
            // rc.conf holds no secrets.
            if (connection.generated) {
                return message.createReply();
            }
            connection.settings = Secrets::removed(connection.settings);
            ++connection.version;
            QString error;
            if (!connection.unsaved && !save(connection, &error)) {
                return message.createErrorReply(FailedError, error);
            }
            updateConnectionProperties(connection);
            connection.object->emitSignal(ConnectionInterface, QStringLiteral("Updated"));
            return message.createReply();
        });
    });

    object.addSignal(i, QStringLiteral("Updated"), QString());
    object.addSignal(i, QStringLiteral("Removed"), QString());
}

std::variant<VariantMapMap, QDBusMessage> SettingsService::parse(const QDBusMessage &message, const QVariant &argument) const
{
    QString error;
    const std::optional<VariantMapMap> settings = SettingsValue::fromArgument(argument, &error);
    if (!settings) {
        return message.createErrorReply(InvalidPropertyError, error);
    }
    if (const auto invalid = validate(message, *settings)) {
        return *invalid;
    }
    return *settings;
}

std::optional<QDBusMessage> SettingsService::validate(const QDBusMessage &message, const VariantMapMap &settings) const
{
    if (!settings.contains(QStringLiteral("connection"))) {
        return message.createErrorReply(MissingSettingError, QStringLiteral("connection: setting is missing"));
    }
    for (const QString &key : {QStringLiteral("id"), QStringLiteral("uuid"), QStringLiteral("type")}) {
        if (connectionValue(settings, key).isEmpty()) {
            return message.createErrorReply(MissingPropertyError, QStringLiteral("connection.%1: property is missing").arg(key));
        }
    }
    if (QUuid(connectionValue(settings, QStringLiteral("uuid"))).isNull()) {
        return message.createErrorReply(InvalidPropertyError, QStringLiteral("connection.uuid: not a valid UUID"));
    }
    return std::nullopt;
}

std::optional<QDBusMessage> SettingsService::checkAccess(const QDBusMessage &message, const VariantMapMap &settings) const
{
    const QStringList users = permittedUsers(settings);
    if (users.isEmpty() || m_authorizer->uid(message.service()) == 0u || users.contains(m_authorizer->userName(message.service()))) {
        return std::nullopt;
    }
    return message.createErrorReply(PermissionDeniedError, QStringLiteral("The connection isn't visible to this user"));
}

QString SettingsService::modifyAction(const QDBusMessage &message, const VariantMapMap &settings) const
{
    const QStringList users = permittedUsers(settings);
    const QString caller = m_authorizer->userName(message.service());
    const bool own = !users.isEmpty() && std::all_of(users.cbegin(), users.cend(), [&caller](const QString &user) {
        return user == caller;
    });
    return own ? ModifyOwn : ModifySystem;
}

QDBusMessage SettingsService::authorize(const QDBusMessage &message, const QString &action, Reply allowed)
{
    m_authorizer->check(message.service(), action, true, [this, message, allowed = std::move(allowed)](Authorizer::Result result) {
        const QDBusMessage reply =
            result == Authorizer::Result::Yes ? allowed() : message.createErrorReply(PermissionDeniedError, QStringLiteral("Insufficient privileges."));
        if (reply.type() != QDBusMessage::InvalidMessage && message.isReplyRequired()) {
            m_bus.send(reply);
        }
    });
    return QDBusMessage();
}

QDBusMessage SettingsService::add(const QDBusMessage &message, bool toDisk, bool withResults)
{
    auto parsed = parse(message, message.arguments().value(0));
    if (auto *error = std::get_if<QDBusMessage>(&parsed)) {
        return *error;
    }
    addForCaller(message, std::get<VariantMapMap>(parsed), toDisk, [this, message, withResults](const QString &path, const QDBusMessage &error) {
        QDBusMessage reply = error;
        if (reply.type() == QDBusMessage::InvalidMessage) {
            const QVariant object = QVariant::fromValue(QDBusObjectPath(path));
            reply = withResults ? message.createReply(QVariantList{object, QVariant::fromValue(QVariantMap())}) : message.createReply(object);
        }
        if (message.isReplyRequired()) {
            m_bus.send(reply);
        }
    });
    return QDBusMessage();
}

void SettingsService::addForCaller(const QDBusMessage &message,
                                   const VariantMapMap &settings,
                                   bool toDisk,
                                   std::function<void(const QString &path, const QDBusMessage &error)> done)
{
    const QString uuid = connectionValue(settings, QStringLiteral("uuid"));
    if (const auto invalid = validate(message, settings)) {
        done(QString(), *invalid);
        return;
    }
    if (findByUuid(uuid)) {
        done(QString(), message.createErrorReply(UuidExistsError, QStringLiteral("A connection with this UUID already exists")));
        return;
    }
    if (const auto denied = checkAccess(message, settings)) {
        done(QString(), *denied);
        return;
    }

    // A refusal is sent to the caller by authorize() itself.
    authorize(message, modifyAction(message, settings), [this, message, settings, uuid, toDisk, done] {
        if (findByUuid(uuid)) {
            done(QString(), message.createErrorReply(UuidExistsError, QStringLiteral("A connection with this UUID already exists")));
            return QDBusMessage();
        }
        Connection &connection = addConnection(Secrets::systemOwned(settings), !toDisk, QString());
        QString error;
        if (toDisk && !save(connection, &error)) {
            removeConnection(connection.path());
            done(QString(), message.createErrorReply(FailedError, error));
            return QDBusMessage();
        }
        // Agent-owned secrets go to the caller's keyring, never to the daemon's store.
        if (m_agents) {
            m_agents->saveSecrets(settings, connection.path(), message.service());
        }
        done(connection.path(), QDBusMessage());
        return QDBusMessage();
    });
}

QDBusMessage SettingsService::update(const QDBusMessage &message, const QString &path, const QVariant &argument, std::optional<bool> toDisk, bool withResults)
{
    Connection *connection = find(path);
    if (!connection) {
        return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
    }
    const bool fromRcConf = connection->generated && connection->filename == RcConfFile;
    if (fromRcConf && toDisk == false) {
        return message.createErrorReply(NotSupportedError, QStringLiteral("Connections from /etc/rc.conf are always saved there"));
    }

    // Update2 may leave the settings out and only change where the connection is kept.
    std::optional<VariantMapMap> settings;
    if (!withResults || !qdbus_cast<VariantMapMap>(argument).isEmpty()) {
        auto parsed = parse(message, argument);
        if (auto *error = std::get_if<QDBusMessage>(&parsed)) {
            return *error;
        }
        settings = std::get<VariantMapMap>(parsed);
        if (connectionValue(*settings, QStringLiteral("uuid")) != connection->uuid()) {
            return message.createErrorReply(InvalidPropertyError, QStringLiteral("connection.uuid: the UUID can't be changed"));
        }
    }
    for (const VariantMapMap &check : {connection->settings, settings.value_or(connection->settings)}) {
        if (const auto denied = checkAccess(message, check)) {
            return *denied;
        }
    }

    if (fromRcConf) {
        if (settings
            && (connectionValue(*settings, QStringLiteral("interface-name")) != connection->interfaceName()
                || connectionValue(*settings, QStringLiteral("type")) != connection->type())) {
            return message.createErrorReply(InvalidPropertyError,
                                            QStringLiteral("connection.interface-name: a connection from /etc/rc.conf stays with its wired interface"));
        }
        return authorize(message, ModifySystem, [this, message, path, settings, withResults] {
            const Connection *connection = find(path);
            if (!connection) {
                return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
            }
            return writeRcConf(message, *connection, settings.value_or(connection->settings), withResults);
        });
    }
    const bool system =
        modifyAction(message, connection->settings) == ModifySystem || modifyAction(message, settings.value_or(connection->settings)) == ModifySystem;

    return authorize(message, system ? ModifySystem : ModifyOwn, [this, message, path, settings, toDisk, withResults] {
        Connection *connection = find(path);
        if (!connection) {
            return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
        }
        // A network from wpa_supplicant.conf becomes the daemon's own, under the same UUID, and
        // takes its place; the file's lines aren't the daemon's to change.
        if (connection->generated) {
            connection->generated = false;
            connection->filename.clear();
            connection->unsaved = false;
        }
        if (settings) {
            connection->settings = Secrets::systemOwned(Secrets::withPreviousSecrets(*settings, connection->settings));
            ++connection->version;
            if (m_agents) {
                m_agents->saveSecrets(*settings, path, message.service());
            }
        }
        const bool disk = toDisk.value_or(!connection->unsaved);
        QString error;
        if (disk && !save(*connection, &error)) {
            return message.createErrorReply(FailedError, error);
        }
        if (!disk) {
            connection->unsaved = true;
        }
        updateConnectionProperties(*connection);
        connection->object->emitSignal(ConnectionInterface, QStringLiteral("Updated"));
        Q_EMIT connectionsChanged();
        return withResults ? message.createReply(QVariant::fromValue(QVariantMap())) : message.createReply();
    });
}

QDBusMessage SettingsService::modifyConnection(const QDBusMessage &message, const QString &path, std::function<QDBusMessage(Connection &)> change)
{
    const Connection *connection = find(path);
    if (!connection) {
        return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
    }
    if (const auto denied = checkAccess(message, connection->settings)) {
        return *denied;
    }
    return authorize(message, modifyAction(message, connection->settings), [this, message, path, change = std::move(change)] {
        Connection *connection = find(path);
        if (!connection) {
            return message.createErrorReply(InvalidConnectionError, QStringLiteral("The connection was removed"));
        }
        return change(*connection);
    });
}

QDBusMessage
SettingsService::writeRcConf(const QDBusMessage &message, const Connection &connection, const std::optional<VariantMapMap> &settings, bool withResults)
{
    if (connection.filename != RcConfFile) {
        return message.createErrorReply(NotSupportedError,
                                        QStringLiteral("This network comes from %1; remove it with networkmgr or in that file").arg(connection.filename));
    }
    if (!m_rcConfWriter) {
        return message.createErrorReply(NotSupportedError, QStringLiteral("rc.conf can't be changed on this system"));
    }
    // The connection is made again from rc.conf once it is written.
    m_rcConfWriter(connection.interfaceName(), settings, [this, message, withResults](const QString &error) {
        QDBusMessage reply;
        if (!error.isEmpty()) {
            reply = message.createErrorReply(FailedError, error);
        } else {
            reply = withResults ? message.createReply(QVariant::fromValue(QVariantMap())) : message.createReply();
        }
        if (message.isReplyRequired()) {
            m_bus.send(reply);
        }
    });
    return QDBusMessage();
}

bool SettingsService::save(Connection &connection, QString *error)
{
    if (!QDir().mkpath(m_storeDirectory)
        || !QFile::setPermissions(m_storeDirectory, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)) {
        *error = QStringLiteral("Couldn't create %1").arg(m_storeDirectory);
        return false;
    }
    const QString filename = QDir(m_storeDirectory).filePath(connection.uuid());
    QSaveFile file(filename);
    if (!file.open(QIODevice::WriteOnly) || file.write(SettingsValue::serialize(connection.settings)) < 0 || !file.commit()) {
        *error = QStringLiteral("Couldn't write %1: %2").arg(filename, file.errorString());
        return false;
    }
    QFile::setPermissions(filename, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    connection.filename = filename;
    connection.unsaved = false;
    updateConnectionProperties(connection);
    return true;
}

void SettingsService::load()
{
    QStringList present;
    const QDir directory(m_storeDirectory);
    const QStringList files = directory.entryList(QDir::Files);
    for (const QString &name : files) {
        const QString filename = directory.filePath(name);
        QFile file(filename);
        const std::optional<VariantMapMap> settings = file.open(QIODevice::ReadOnly) ? SettingsValue::deserialize(file.readAll()) : std::nullopt;
        const QString uuid = settings ? connectionValue(*settings, QStringLiteral("uuid")) : QString();
        if (uuid.isEmpty()) {
            sonicWarning() << "Ignoring" << filename << ": not a stored connection";
            continue;
        }
        present.append(uuid);

        const Connection *existing = findByUuid(uuid);
        if (existing && existing->generated) {
            // A stored connection takes the place of one made from rc.conf.
            removeConnection(existing->path());
            existing = nullptr;
        }
        if (!existing) {
            Connection &connection = addConnection(*settings, false, QString());
            connection.filename = filename;
            updateConnectionProperties(connection);
            continue;
        }
        Connection *connection = find(existing->path());
        if (connection->settings != *settings && !connection->unsaved) {
            connection->settings = *settings;
            ++connection->version;
            updateConnectionProperties(*connection);
            connection->object->emitSignal(ConnectionInterface, QStringLiteral("Updated"));
            Q_EMIT connectionsChanged();
        }
    }

    QStringList gone;
    for (const auto &connection : m_connections) {
        if (!connection->generated && !connection->unsaved && !present.contains(connection->uuid())) {
            gone.append(connection->path());
        }
    }
    for (const QString &path : std::as_const(gone)) {
        removeConnection(path);
    }
}

void SettingsService::setSecretAgents(SecretAgents *agents)
{
    m_agents = agents;
}

void SettingsService::setGenerated(const QString &filename, const QList<VariantMapMap> &generated)
{
    QStringList uuids;
    for (const VariantMapMap &settings : generated) {
        const QString uuid = connectionValue(settings, QStringLiteral("uuid"));
        uuids.append(uuid);
        const Connection *existing = findByUuid(uuid);
        if (!existing) {
            addConnection(settings, false, filename);
            continue;
        }
        if (!existing->generated || existing->filename != filename || existing->settings == settings) {
            continue;
        }
        Connection *connection = find(existing->path());
        connection->settings = settings;
        ++connection->version;
        updateConnectionProperties(*connection);
        if (m_registered) {
            connection->object->emitSignal(ConnectionInterface, QStringLiteral("Updated"));
        }
        Q_EMIT connectionsChanged();
    }

    QStringList gone;
    for (const auto &connection : m_connections) {
        if (connection->generated && connection->filename == filename && !uuids.contains(connection->uuid())) {
            gone.append(connection->path());
        }
    }
    for (const QString &path : std::as_const(gone)) {
        removeConnection(path);
    }
}
