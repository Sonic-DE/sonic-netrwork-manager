/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "authorizer.h"
#include "backend.h"
#include "dbusobject.h"
#include "dbustypes.h"
#include "secretagents.h"
#include "settingsservice.h"
#include "wifidevice.h"

#include <QDBusConnection>
#include <QMap>
#include <QNetworkAccessManager>
#include <QObject>
#include <QSet>
#include <QTimer>

#include <memory>
#include <vector>

/*!
 * Serves the part of NetworkManager's published D-Bus API that NetworkManagerQt and the
 * applet use, from the state a Backend reports.
 */
class Daemon : public QObject {
    Q_OBJECT

public:
    // Stored connections are kept in storeDirectory; configFile holds the daemon's own settings,
    // such as the connectivity check.
    Daemon(const QDBusConnection &bus, Backend *backend, const QString &storeDirectory, const QString &configFile = QString(), QObject *parent = nullptr);
    ~Daemon() override;

    // Registers every object, then takes the bus name, so clients never see a half-built tree.
    bool start();

private:
    struct Device {
        Link link;
        uint state = 0;
        std::unique_ptr<DBusObject> object;
        std::unique_ptr<DBusObject> ip4;
        std::unique_ptr<DBusObject> ip6;
        // The connection active on the device, when there is one.
        std::unique_ptr<DBusObject> active;
        // The connection the daemon activated on the device, until it is deactivated.
        QString activation;
        QTimer activationTimeout;
        bool autoconnect = true;
        // Disconnected by the user: nothing comes up by itself until the cable is plugged again.
        bool blocked = false;
        // Connections that failed to come up by themselves since the cable was plugged.
        QSet<QString> failedAutoconnect;
        // Why the next state change happens, when the daemon knows.
        uint pendingReason = 0;

        // Wi-Fi only: the interface's wpa_supplicant, and where its activation stands.
        std::unique_ptr<WifiDevice> wifi;
        enum class WifiPhase {
            None,
            Secrets,
            Associating,
        } wifiPhase = WifiPhase::None;
        // DHCP and the other addresses start once the network is joined.
        bool ipStarted = false;
        // A hotspot runs on the device (or is being set up, until hotspotUp).
        bool hotspot = false;
        bool hotspotUp = false;
        // The interface is being replaced (hotspot on or off): it may vanish for a moment.
        bool rebuilding = false;
        // How often clients want the traffic counters, 0 for never.
        uint refreshRate = 0;
    };

    void setUpManager();
    std::unique_ptr<Device> createDevice(const Link &link);
    void update();
    void updateDevice(Device &device, const Link &link, const DefaultRoutes &routes);
    void updateActiveConnection(Device &device, const SettingsService::Connection *connection, uint state, const DefaultRoutes &routes, uint reason);
    void updateManager(const DefaultRoutes &routes);
    ObjectPathList devicePaths() const;
    QDBusMessage permissions(const QDBusMessage &message);
    void setUpWifi(Device &device);
    // The connections made from the networks wpa_supplicant.conf configures.
    QList<VariantMapMap> wifiConnections() const;
    // The connection for what a Wi-Fi device is joined to without the daemon, if any.
    const SettingsService::Connection *joinedConnection(const Device &device) const;
    void startWifi(Device &device, const SettingsService::Connection &connection, uint secretFlags);
    void connectWifi(Device &device, const QString &uuid, const VariantMapMap &settings);
    void startHotspot(Device &device, const QString &uuid, const VariantMapMap &settings);
    // Why the device can't run the connection as a hotspot, or nothing.
    std::optional<QString> hotspotProblem(Device &device, const VariantMapMap &settings);
    QDBusMessage setWirelessEnabled(const QDBusMessage &message, bool enabled);
    void updateStatisticsTimer();
    // The connectivity check: an HTTP request to the configured URI, when there is one.
    void loadConfig();
    bool connectivityCheckOn() const;
    void checkConnectivity();

    Device *findDevice(const QString &path);
    // The device a connection would be activated on, or why there is none.
    std::variant<Device *, QDBusMessage> deviceFor(const QDBusMessage &message, const SettingsService::Connection &connection, const QString &devicePath);
    // Checks the caller with polkit, then replies with what allowed() returns.
    QDBusMessage authorize(const QDBusMessage &message, const QString &action, std::function<QDBusMessage()> allowed);
    QDBusMessage activate(const QDBusMessage &message, const QString &connectionPath, const QString &devicePath);
    QDBusMessage addAndActivate(const QDBusMessage &message, bool withOptions);
    QDBusMessage deactivate(const QDBusMessage &message, Device &device);
    QDBusMessage enable(const QDBusMessage &message, bool enabled);
    void startActivation(Device &device, const SettingsService::Connection &connection);
    void stopActivation(Device &device, uint reason);
    void failActivation(const QString &devicePath);
    void autoconnect(Device &device);
    void writeRcConf(const QString &interface, const std::optional<VariantMapMap> &settings, std::function<void(const QString &error)> done);

    QDBusConnection m_bus;
    Backend *m_backend;
    bool m_started = false;
    bool m_networkingEnabled = true;
    bool m_wirelessEnabled = true;
    // The connections that were active when networking was switched off, by interface.
    QMap<QString, QString> m_asleep;
    std::unique_ptr<Authorizer> m_authorizer;
    std::unique_ptr<SecretAgents> m_agents;
    std::unique_ptr<SettingsService> m_settings;
    std::unique_ptr<DBusObject> m_manager;
    std::vector<std::unique_ptr<Device>> m_devices;
    uint m_nextDevice = 1;
    uint m_nextIp4Config = 1;
    uint m_nextIp6Config = 1;
    uint m_nextActiveConnection = 1;
    uint m_nextAccessPoint = 1;
    QTimer m_statisticsTimer;

    QString m_configFile;
    QString m_checkUri;
    QString m_checkResponse;
    bool m_checkEnabled = true;
    // The last check's answer, NM_CONNECTIVITY_UNKNOWN before the first.
    uint m_checkedConnectivity = 0;
    bool m_checking = false;
    bool m_wasGlobal = false;
    QTimer m_checkTimer;
    std::unique_ptr<QNetworkAccessManager> m_network;
    // CheckConnectivity calls waiting for the check that runs.
    QList<QDBusMessage> m_waitingChecks;
};
