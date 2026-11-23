/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "authorizer.h"

#include "dbustypes.h"

#include <QDBusArgument>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>

#include <Sonic/Logging/Log>

#include <pwd.h>
#include <unistd.h>

namespace {
const QString PolkitService = QStringLiteral("org.freedesktop.PolicyKit1");
const QString PolkitPath = QStringLiteral("/org/freedesktop/PolicyKit1/Authority");
const QString PolkitInterface = QStringLiteral("org.freedesktop.PolicyKit1.Authority");
constexpr uint AllowUserInteraction = 0x1;
// Long enough for the user to type a password.
constexpr int InteractiveTimeoutMs = 5 * 60 * 1000;

// Polkit's subject, (sa{sv}).
struct Subject {
    QString kind;
    QVariantMap details;
};

QDBusArgument &operator<<(QDBusArgument &argument, const Subject &subject)
{
    argument.beginStructure();
    argument << subject.kind << subject.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, Subject &subject)
{
    argument.beginStructure();
    argument >> subject.kind >> subject.details;
    argument.endStructure();
    return argument;
}
}

Q_DECLARE_METATYPE(Subject)

Authorizer::Authorizer(const QDBusConnection &bus, QObject *parent)
    : QObject(parent)
    , m_bus(bus)
{
    qDBusRegisterMetaType<Subject>();
    qDBusRegisterMetaType<StringMap>();
    m_bus.connect(PolkitService, PolkitPath, PolkitInterface, QStringLiteral("Changed"), this, SIGNAL(changed()));
}

QStringList Authorizer::actions()
{
    return {
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-network"),
        QStringLiteral("org.freedesktop.NetworkManager.reload"),
        QStringLiteral("org.freedesktop.NetworkManager.sleep-wake"),
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-wifi"),
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-wwan"),
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-wimax"),
        QStringLiteral("org.freedesktop.NetworkManager.network-control"),
        QStringLiteral("org.freedesktop.NetworkManager.wifi.scan"),
        QStringLiteral("org.freedesktop.NetworkManager.wifi.share.protected"),
        QStringLiteral("org.freedesktop.NetworkManager.wifi.share.open"),
        QStringLiteral("org.freedesktop.NetworkManager.settings.modify.own"),
        QStringLiteral("org.freedesktop.NetworkManager.settings.modify.system"),
        QStringLiteral("org.freedesktop.NetworkManager.settings.modify.hostname"),
        QStringLiteral("org.freedesktop.NetworkManager.settings.modify.global-dns"),
        QStringLiteral("org.freedesktop.NetworkManager.checkpoint-rollback"),
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-statistics"),
        QStringLiteral("org.freedesktop.NetworkManager.enable-disable-connectivity-check"),
    };
}

std::optional<uint> Authorizer::uid(const QString &sender) const
{
    const QDBusReply<uint> reply = m_bus.interface()->serviceUid(sender);
    if (!reply.isValid()) {
        return std::nullopt;
    }
    return reply.value();
}

QString Authorizer::userName(const QString &sender) const
{
    const std::optional<uint> id = uid(sender);
    if (!id) {
        return {};
    }
    long size = sysconf(_SC_GETPW_R_SIZE_MAX);
    QByteArray buffer(size > 0 ? size : 16384, Qt::Uninitialized);
    passwd entry = {};
    passwd *result = nullptr;
    if (getpwuid_r(*id, &entry, buffer.data(), buffer.size(), &result) != 0 || !result) {
        return {};
    }
    return QString::fromLocal8Bit(result->pw_name);
}

void Authorizer::check(const QString &sender, const QString &action, bool interactive, std::function<void(Result)> done)
{
    const std::optional<uint> id = uid(sender);
    if (!id) {
        done(Result::No);
        return;
    }
    if (*id == 0) {
        done(Result::Yes);
        return;
    }

    QDBusMessage call = QDBusMessage::createMethodCall(PolkitService, PolkitPath, PolkitInterface, QStringLiteral("CheckAuthorization"));
    const Subject subject{QStringLiteral("system-bus-name"), {{QStringLiteral("name"), sender}}};
    call << QVariant::fromValue(subject) << action << QVariant::fromValue(StringMap()) << uint(interactive ? AllowUserInteraction : 0) << QString();

    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(call, interactive ? InteractiveTimeoutMs : -1), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [watcher, action, done = std::move(done)] {
        watcher->deleteLater();
        const QDBusMessage reply = watcher->reply();
        if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
            sonicWarning() << "Polkit couldn't check" << action << reply.errorMessage();
            done(Result::No);
            return;
        }
        // (bba{ss}): authorized, a challenge would authorize, details.
        const QDBusArgument result = reply.arguments().constFirst().value<QDBusArgument>();
        bool authorized = false;
        bool challenge = false;
        StringMap details;
        result.beginStructure();
        result >> authorized >> challenge >> details;
        result.endStructure();
        done(authorized ? Result::Yes : challenge ? Result::Auth : Result::No);
    });
}
