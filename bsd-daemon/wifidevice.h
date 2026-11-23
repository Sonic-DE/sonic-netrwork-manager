/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "backend.h"
#include "dbusobject.h"
#include "dbustypes.h"
#include "wpa.h"

#include <QDBusConnection>
#include <QMap>
#include <QObject>
#include <QTimer>

#include <functional>
#include <map>
#include <memory>

/*!
 * One Wi-Fi interface through its wpa_supplicant: scans and their access points (each an
 * AccessPoint object on the bus), the association state, and the network the daemon asked for.
 */
class WifiDevice : public QObject {
    Q_OBJECT

public:
    WifiDevice(const QDBusConnection &bus, Backend *backend, const QString &interface, std::function<QString()> nextAccessPointPath, QObject *parent = nullptr);
    ~WifiDevice() override;

    // Starts or finds wpa_supplicant and connects to it; ready() when that worked.
    void start();
    // Stops wpa_supplicant and forgets the access points (Wi-Fi switched off).
    void stop();
    bool ready() const;
    void registerOnBus();

    void scan();
    // Milliseconds of CLOCK_BOOTTIME at the last scan, or -1.
    qint64 lastScan() const;
    ObjectPathList accessPoints() const;
    // The access point of the current association, or "/".
    QDBusObjectPath activeAccessPoint() const;
    // The access point with the strongest signal for an SSID, or "/".
    QDBusObjectPath bestAccessPoint(const QByteArray &ssid) const;
    // What the last scan found about the access point at path.
    std::optional<Wpa::ScanResult> accessPoint(const QString &path) const;
    bool associated() const;
    QByteArray ssid() const;
    // In kb/s, of the current association.
    uint bitrate() const;
    uint capabilities() const;

    // The networks wpa_supplicant.conf configures (not the daemon's own).
    QList<Wpa::Network> configuredNetworks() const;
    // Reads them again, after wpa_supplicant.conf changed.
    void refreshNetworks();
    // Adds the network, replacing the daemon's previous one, and selects it.
    void connectTo(const Wpa::Variables &variables, const QString &tag, std::function<void(const QString &error)> done);
    // Selects a network from wpa_supplicant.conf.
    void selectConfigured(int id, std::function<void(const QString &error)> done);
    // Leaves the network and removes the daemon's.
    void disconnectNetwork();

Q_SIGNALS:
    void accessPointAdded(const QDBusObjectPath &path);
    void accessPointRemoved(const QDBusObjectPath &path);
    // Scan results, association or readiness changed.
    void changed();
    // wpa_supplicant gave up on the selected network because of its password.
    void wrongKey();

private:
    struct AccessPoint {
        Wpa::ScanResult result;
        std::unique_ptr<DBusObject> object;
    };

    void connectToSupplicant(const QString &controlPath);
    void handleEvent(const QString &event);
    void readScanResults();
    void readStatus();
    void readNetworks();
    void lost();
    void setVariables(int id, Wpa::Variables variables, std::function<void(const QString &error)> done);

    QDBusConnection m_bus;
    Backend *m_backend;
    QString m_interface;
    std::function<QString()> m_nextAccessPointPath;
    bool m_registered = false;
    bool m_stopped = false;
    std::unique_ptr<WpaControl> m_control;
    std::unique_ptr<WpaControl> m_monitor;
    // By lower-case BSSID.
    std::map<QString, AccessPoint> m_accessPoints;
    QMap<QString, QString> m_status;
    QList<Wpa::Network> m_networks;
    int m_ownNetwork = -1;
    qint64 m_lastScan = -1;
    QTimer m_scanTimer;
    QTimer m_retry;
};
