/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QHostAddress>
#include <QList>
#include <QMap>
#include <QObject>
#include <QString>

#include <functional>

namespace Activation {
struct Plan;
}

struct IpAddress {
    QHostAddress address;
    uint prefix = 0;

    bool operator==(const IpAddress &other) const = default;
};

// One wired interface as the system reports it.
struct Link {
    QString name;
    QString driver;
    QString hwAddress;
    uint mtu = 0;
    uint speedMbps = 0;
    bool up = false;
    // For Wi-Fi: associated with a network.
    bool carrier = false;
    bool wireless = false;
    quint64 rxBytes = 0;
    quint64 txBytes = 0;
    QList<IpAddress> ipv4;
    QList<IpAddress> ipv6;

    bool operator==(const Link &other) const = default;
};

// A hotspot: an access point on a Wi-Fi interface, handing out addresses and sharing the uplink.
struct Hotspot {
    QByteArray ssid;
    // "wpa-psk", "sae", or empty for an open network.
    QString keyManagement;
    QString passphrase;
    // "a" (5 GHz) or "bg" (2.4 GHz).
    QString band;
    // 0 for the band's usual channel.
    uint channel = 0;
    // The hotspot's own address; clients get addresses from the rest of its network.
    IpAddress address;
    // The interface whose connection is shared, or none.
    QString uplink;
};

struct DefaultRoute {
    QString interface;
    QHostAddress gateway;

    bool operator==(const DefaultRoute &other) const = default;
};

struct DefaultRoutes {
    DefaultRoute ipv4;
    DefaultRoute ipv6;

    bool operator==(const DefaultRoutes &other) const = default;
};

/*!
 * Where the daemon reads the system's network state from. It never keeps its own idea of that
 * state: changed() tells it to read links() and defaultRoutes() again.
 */
class Backend : public QObject {
    Q_OBJECT

public:
    using QObject::QObject;

    virtual QList<Link> links() const = 0;
    virtual DefaultRoutes defaultRoutes() const = 0;
    // The variables set in /etc/rc.conf and its companions, by name.
    virtual QMap<QString, QString> rcConf() const = 0;
    // Reads rc.conf again; changed() follows if it differs.
    virtual void reloadRcConf() = 0;
    // Reads the interfaces now, for traffic counters; changed() follows if anything differs.
    virtual void poll() = 0;

    // Configures the interface as the plan says; the result shows in links().
    virtual void activate(const QString &interface, const Activation::Plan &plan) = 0;
    // Stops DHCP and router solicitation and removes the addresses, routes and name servers.
    virtual void deactivate(const QString &interface) = 0;
    virtual void setInterfaceUp(const QString &interface, bool up) = 0;
    // Sets and removes rc.conf variables; done gets an error text, empty on success.
    virtual void changeRcConf(const QMap<QString, QString> &set, const QStringList &remove, std::function<void(const QString &error)> done) = 0;

    // Makes sure wpa_supplicant runs for the Wi-Fi interface; done gets its control socket's path,
    // or an error text.
    virtual void startSupplicant(const QString &interface, std::function<void(const QString &controlPath, const QString &error)> done) = 0;
    virtual void stopSupplicant(const QString &interface) = 0;
    // Where the daemon's own control sockets are bound: private to root.
    virtual QString controlClientDirectory() const = 0;

    // Whether the Wi-Fi interface's card can be an access point.
    virtual bool canHostHotspot(const QString &interface) = 0;
    // Turns the Wi-Fi interface into the hotspot (wpa_supplicant must be stopped first).
    virtual void startHotspot(const QString &interface, const Hotspot &hotspot, std::function<void(const QString &error)> done) = 0;
    // Takes the hotspot down and makes the interface an ordinary Wi-Fi client again.
    virtual void stopHotspot(const QString &interface, std::function<void()> done) = 0;

Q_SIGNALS:
    void changed();
    // wpa_supplicant.conf was changed, by networkmgr or by hand.
    void supplicantConfigChanged();
};
