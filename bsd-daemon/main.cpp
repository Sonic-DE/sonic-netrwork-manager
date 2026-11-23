/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "daemon.h"
#include "freebsdbackend.h"

#include <QCoreApplication>
#include <QDBusConnection>

#include <Sonic/Logging/Log>
#include <Sonic/Logging/Logging>

SONIC_LOGGING_COMPONENT("org.sonicde.network.daemon")

#include <sys/stat.h>

namespace {
// Root-only, 0600 files: they hold the system's Wi-Fi and VPN secrets.
const QString StoreDirectory = QStringLiteral("/var/db/sonic-network/connections");
}

int main(int argc, char **argv)
{
    umask(077);
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("sonic-network-daemon"));
    Sonic::Logging::install();

    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        sonicCritical() << "Couldn't connect to the system bus:" << bus.lastError().message();
        return 1;
    }

    FreeBSDBackend backend;
    if (!backend.open()) {
        return 1;
    }
    Daemon daemon(bus, &backend, StoreDirectory, QStringLiteral(SONIC_NETWORK_DAEMON_CONFIG));
    if (!daemon.start()) {
        return 1;
    }
    return app.exec();
}
