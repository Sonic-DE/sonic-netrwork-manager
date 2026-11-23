/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QDBusConnection>
#include <QObject>
#include <QStringList>

#include <functional>
#include <optional>

/*!
 * Asks polkit whether a caller on the bus may carry out one of NetworkManager's actions.
 * Root is always allowed, as with NetworkManager.
 */
class Authorizer : public QObject {
    Q_OBJECT

public:
    enum class Result {
        Yes,
        No,
        Auth, // allowed after the user authenticates
    };

    explicit Authorizer(const QDBusConnection &bus, QObject *parent = nullptr);

    // Every action of NetworkManager's polkit policy.
    static QStringList actions();

    std::optional<uint> uid(const QString &sender) const;
    // The caller's login name, as connection permissions name users.
    QString userName(const QString &sender) const;

    // Interactive checks let polkit ask the user to authenticate.
    void check(const QString &sender, const QString &action, bool interactive, std::function<void(Result)> done);

Q_SIGNALS:
    // Polkit's rules or sessions changed, so earlier answers may no longer hold.
    void changed();

private:
    QDBusConnection m_bus;
};
