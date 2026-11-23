/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "backend.h"

#include <QFileSystemWatcher>
#include <QSocketNotifier>
#include <QTimer>

#include <memory>

/*!
 * Reads wired interfaces with getifaddrs() and default routes from the routing table, and
 * reads them again whenever the kernel's routing socket reports a change.
 */
class FreeBSDBackend : public Backend {
    Q_OBJECT

public:
    explicit FreeBSDBackend(QObject *parent = nullptr);
    ~FreeBSDBackend() override;

    bool open();

    QList<Link> links() const override;
    DefaultRoutes defaultRoutes() const override;
    QMap<QString, QString> rcConf() const override;
    void reloadRcConf() override;
    void poll() override;
    void activate(const QString &interface, const Activation::Plan &plan) override;
    void deactivate(const QString &interface) override;
    void setInterfaceUp(const QString &interface, bool up) override;
    void changeRcConf(const QMap<QString, QString> &set, const QStringList &remove, std::function<void(const QString &error)> done) override;
    void startSupplicant(const QString &interface, std::function<void(const QString &controlPath, const QString &error)> done) override;
    void stopSupplicant(const QString &interface) override;
    QString controlClientDirectory() const override;
    bool canHostHotspot(const QString &interface) override;
    void startHotspot(const QString &interface, const Hotspot &hotspot, std::function<void(const QString &error)> done) override;
    void stopHotspot(const QString &interface, std::function<void()> done) override;

    // Whether a routing-socket message reports a change to interfaces, addresses or routes.
    static bool isStateChange(const char *message, size_t length);
    static bool isManaged(const QString &name);

private:
    struct Command {
        QString program;
        QStringList arguments;
        QByteArray input;
        // A file to write (root only) before the program runs, e.g. its configuration.
        QString file = {};
        QByteArray fileContents = {};
    };

    // Runs the commands one after another without blocking. A failing command is logged; with
    // stopOnError the rest are skipped and done gets the error.
    void run(QList<Command> commands, bool stopOnError, std::function<void(const QString &error)> done = {});
    // Stops DHCP and router solicitation and removes addresses, default routes and name servers.
    QList<Command> teardown(const QString &interface) const;
    void readRoutingSocket();
    void refresh();
    // Gives each Wi-Fi card without one a wlan interface, recorded in rc.conf for boot.
    void createWlanInterfaces();
    // Watches rc.conf, rc.conf.local and wpa_supplicant.conf for changes made outside the daemon.
    void watchConfiguration();
    QString supplicantConf() const;

    int m_socket = -1;
    std::unique_ptr<QSocketNotifier> m_notifier;
    QTimer m_refresh;
    QList<Link> m_links;
    DefaultRoutes m_routes;
    QMap<QString, QString> m_rcConf;
    QFileSystemWatcher m_watcher;
    // One re-read for a burst of writes; editors and sysrc replace the file.
    QTimer m_rcConfChanged;
    QTimer m_supplicantConfChanged;
    // The Wi-Fi card under each hotspot, to make it a client again.
    QMap<QString, QString> m_hotspotCards;
    QMap<QString, bool> m_hostapCapable;
};
