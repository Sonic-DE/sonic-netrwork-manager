/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "wifidevice.h"

#include <QPointer>

#include <Sonic/Logging/Log>

#include <ctime>

#include <nm-dbus-interface.h>

namespace {
const QString AccessPointInterface = QStringLiteral(NM_DBUS_INTERFACE_ACCESS_POINT);
constexpr int ScanIntervalMs = 2 * 60 * 1000;
constexpr int RetryMs = 10 * 1000;

qint64 bootTimeMs()
{
    timespec now = {};
    clock_gettime(CLOCK_BOOTTIME, &now);
    return qint64(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

uint maxBitrate(uint frequency)
{
    // In kb/s; the scan list doesn't say, so the band's usual maximum.
    return frequency >= 5000 ? 866700 : 144400;
}

void setAccessPointProperties(DBusObject &object, const Wpa::ScanResult &result, qint64 seenMs)
{
    const Wpa::Security security = Wpa::security(result.flags);
    const QString &i = AccessPointInterface;
    object.set(i, QStringLiteral("Flags"), security.flags);
    object.set(i, QStringLiteral("WpaFlags"), security.wpaFlags);
    object.set(i, QStringLiteral("RsnFlags"), security.rsnFlags);
    object.set(i, QStringLiteral("Ssid"), result.ssid);
    object.set(i, QStringLiteral("Frequency"), result.frequency);
    object.set(i, QStringLiteral("HwAddress"), result.bssid.toUpper());
    object.set(i, QStringLiteral("Mode"), security.mode);
    object.set(i, QStringLiteral("MaxBitrate"), maxBitrate(result.frequency));
    object.set(i, QStringLiteral("Bandwidth"), 20u);
    object.set(i, QStringLiteral("Strength"), QVariant::fromValue(Wpa::strength(result.signal)));
    object.set(i, QStringLiteral("LastSeen"), int(seenMs / 1000));
}
}

WifiDevice::WifiDevice(const QDBusConnection &bus, Backend *backend, const QString &interface, std::function<QString()> nextAccessPointPath, QObject *parent)
    : QObject(parent)
    , m_bus(bus)
    , m_backend(backend)
    , m_interface(interface)
    , m_nextAccessPointPath(std::move(nextAccessPointPath))
{
    m_scanTimer.setInterval(ScanIntervalMs);
    connect(&m_scanTimer, &QTimer::timeout, this, [this] {
        // Scans while nothing is connected, so the list stays current.
        if (!associated()) {
            scan();
        }
    });
    m_retry.setSingleShot(true);
    m_retry.setInterval(RetryMs);
    connect(&m_retry, &QTimer::timeout, this, &WifiDevice::start);
}

WifiDevice::~WifiDevice() = default;

void WifiDevice::start()
{
    m_stopped = false;
    QPointer<WifiDevice> guard(this);
    m_backend->startSupplicant(m_interface, [guard](const QString &controlPath, const QString &error) {
        if (!guard || guard->m_stopped) {
            return;
        }
        if (!error.isEmpty()) {
            sonicWarning() << "No wpa_supplicant for" << guard->m_interface << ":" << error;
            guard->m_retry.start();
            return;
        }
        guard->connectToSupplicant(controlPath);
    });
}

void WifiDevice::connectToSupplicant(const QString &controlPath)
{
    m_control = std::make_unique<WpaControl>(controlPath, m_backend->controlClientDirectory(), false);
    m_monitor = std::make_unique<WpaControl>(controlPath, m_backend->controlClientDirectory(), true);
    QString error;
    if (!m_control->open(&error) || !m_monitor->open(&error)) {
        sonicWarning() << "Couldn't connect to wpa_supplicant for" << m_interface << ":" << error;
        m_control.reset();
        m_monitor.reset();
        m_retry.start();
        return;
    }
    connect(m_monitor.get(), &WpaControl::eventReceived, this, &WifiDevice::handleEvent);
    connect(m_monitor.get(), &WpaControl::closed, this, &WifiDevice::lost);
    connect(m_control.get(), &WpaControl::closed, this, &WifiDevice::lost);
    sonicInfo() << "Connected to wpa_supplicant for" << m_interface;
    readStatus();
    readNetworks();
    scan();
    m_scanTimer.start();
    Q_EMIT changed();
}

void WifiDevice::stop()
{
    m_stopped = true;
    m_retry.stop();
    m_scanTimer.stop();
    m_control.reset();
    m_monitor.reset();
    m_backend->stopSupplicant(m_interface);
    m_status.clear();
    m_networks.clear();
    m_ownNetwork = -1;
    const auto accessPoints = std::exchange(m_accessPoints, {});
    for (const auto &[bssid, accessPoint] : accessPoints) {
        Q_EMIT accessPointRemoved(accessPoint.object->objectPath());
    }
    Q_EMIT changed();
}

void WifiDevice::lost()
{
    sonicWarning() << "Lost wpa_supplicant for" << m_interface;
    m_control.reset();
    m_monitor.reset();
    m_status.clear();
    m_ownNetwork = -1;
    m_scanTimer.stop();
    if (!m_stopped) {
        m_retry.start();
    }
    Q_EMIT changed();
}

bool WifiDevice::ready() const
{
    return m_control != nullptr;
}

void WifiDevice::registerOnBus()
{
    m_registered = true;
    for (const auto &[bssid, accessPoint] : m_accessPoints) {
        accessPoint.object->registerOnBus();
    }
}

void WifiDevice::scan()
{
    if (m_control) {
        m_control->request(QStringLiteral("SCAN"));
    }
}

qint64 WifiDevice::lastScan() const
{
    return m_lastScan;
}

ObjectPathList WifiDevice::accessPoints() const
{
    ObjectPathList paths;
    for (const auto &[bssid, accessPoint] : m_accessPoints) {
        paths.append(accessPoint.object->objectPath());
    }
    return paths;
}

QDBusObjectPath WifiDevice::activeAccessPoint() const
{
    const auto accessPoint = m_accessPoints.find(m_status.value(QStringLiteral("bssid")).toLower());
    if (!associated() || accessPoint == m_accessPoints.end()) {
        return QDBusObjectPath(QStringLiteral("/"));
    }
    return accessPoint->second.object->objectPath();
}

QDBusObjectPath WifiDevice::bestAccessPoint(const QByteArray &ssid) const
{
    const AccessPoint *best = nullptr;
    for (const auto &[bssid, accessPoint] : m_accessPoints) {
        if (accessPoint.result.ssid == ssid && (!best || accessPoint.result.signal > best->result.signal)) {
            best = &accessPoint;
        }
    }
    return best ? best->object->objectPath() : QDBusObjectPath(QStringLiteral("/"));
}

std::optional<Wpa::ScanResult> WifiDevice::accessPoint(const QString &path) const
{
    for (const auto &[bssid, accessPoint] : m_accessPoints) {
        if (accessPoint.object->path() == path) {
            return accessPoint.result;
        }
    }
    return std::nullopt;
}

bool WifiDevice::associated() const
{
    return m_status.value(QStringLiteral("wpa_state")) == QLatin1String("COMPLETED");
}

QByteArray WifiDevice::ssid() const
{
    return associated() ? Wpa::decodeSsid(m_status.value(QStringLiteral("ssid"))) : QByteArray();
}

uint WifiDevice::bitrate() const
{
    const auto accessPoint = m_accessPoints.find(m_status.value(QStringLiteral("bssid")).toLower());
    return associated() && accessPoint != m_accessPoints.end() ? maxBitrate(accessPoint->second.result.frequency) : 0;
}

uint WifiDevice::capabilities() const
{
    // wpa_supplicant handles the ciphers and protocols; the bands are the ones scans found.
    uint capabilities = NM_WIFI_DEVICE_CAP_CIPHER_WEP40 | NM_WIFI_DEVICE_CAP_CIPHER_WEP104 | NM_WIFI_DEVICE_CAP_CIPHER_TKIP | NM_WIFI_DEVICE_CAP_CIPHER_CCMP
        | NM_WIFI_DEVICE_CAP_WPA | NM_WIFI_DEVICE_CAP_RSN | NM_WIFI_DEVICE_CAP_ADHOC;
    for (const auto &[bssid, accessPoint] : m_accessPoints) {
        capabilities |= NM_WIFI_DEVICE_CAP_FREQ_VALID;
        capabilities |= accessPoint.result.frequency >= 5000 ? NM_WIFI_DEVICE_CAP_FREQ_5GHZ : NM_WIFI_DEVICE_CAP_FREQ_2GHZ;
    }
    return capabilities;
}

QList<Wpa::Network> WifiDevice::configuredNetworks() const
{
    QList<Wpa::Network> networks = m_networks;
    networks.removeIf([this](const Wpa::Network &network) {
        return network.id == m_ownNetwork;
    });
    return networks;
}

void WifiDevice::refreshNetworks()
{
    readNetworks();
}

void WifiDevice::handleEvent(const QString &event)
{
    if (event.startsWith(QLatin1String("CTRL-EVENT-SCAN-RESULTS"))) {
        readScanResults();
    } else if (event.startsWith(QLatin1String("CTRL-EVENT-CONNECTED")) || event.startsWith(QLatin1String("CTRL-EVENT-DISCONNECTED"))
               || event.startsWith(QLatin1String("CTRL-EVENT-STATE-CHANGE")) || event.startsWith(QLatin1String("Associated with"))) {
        readStatus();
    } else if (event.startsWith(QLatin1String("CTRL-EVENT-SSID-TEMP-DISABLED")) && event.contains(QLatin1String("reason=WRONG_KEY"))) {
        Q_EMIT wrongKey();
    } else if (event.startsWith(QLatin1String("CTRL-EVENT-NETWORK-ADDED")) || event.startsWith(QLatin1String("CTRL-EVENT-NETWORK-REMOVED"))) {
        readNetworks();
    } else if (event.startsWith(QLatin1String("CTRL-EVENT-TERMINATING"))) {
        lost();
    }
}

void WifiDevice::readScanResults()
{
    if (!m_control) {
        return;
    }
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("SCAN_RESULTS"), [guard](bool ok, const QString &reply) {
        if (!guard || !ok) {
            return;
        }
        WifiDevice &self = *guard;
        const qint64 now = bootTimeMs();
        self.m_lastScan = now;
        const QList<Wpa::ScanResult> results = Wpa::parseScanResults(reply);
        QStringList seen;
        for (const Wpa::ScanResult &result : results) {
            const QString bssid = result.bssid.toLower();
            seen.append(bssid);
            auto existing = self.m_accessPoints.find(bssid);
            if (existing != self.m_accessPoints.end()) {
                existing->second.result = result;
                setAccessPointProperties(*existing->second.object, result, now);
                continue;
            }
            AccessPoint added{result, std::make_unique<DBusObject>(self.m_bus, self.m_nextAccessPointPath())};
            setAccessPointProperties(*added.object, result, now);
            if (self.m_registered) {
                added.object->registerOnBus();
            }
            const QDBusObjectPath path = added.object->objectPath();
            self.m_accessPoints.emplace(bssid, std::move(added));
            Q_EMIT self.accessPointAdded(path);
        }
        for (auto it = self.m_accessPoints.begin(); it != self.m_accessPoints.end();) {
            if (seen.contains(it->first)) {
                ++it;
                continue;
            }
            const QDBusObjectPath path = it->second.object->objectPath();
            it = self.m_accessPoints.erase(it);
            Q_EMIT self.accessPointRemoved(path);
        }
        Q_EMIT self.changed();
    });
}

void WifiDevice::readStatus()
{
    if (!m_control) {
        return;
    }
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("STATUS"), [guard](bool ok, const QString &reply) {
        if (!guard || !ok) {
            return;
        }
        guard->m_status = Wpa::parseStatus(reply);
        Q_EMIT guard->changed();
    });
}

void WifiDevice::readNetworks()
{
    if (!m_control) {
        return;
    }
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("LIST_NETWORKS"), [guard](bool ok, const QString &reply) {
        if (!guard || !ok) {
            return;
        }
        guard->m_networks = Wpa::parseNetworks(reply);
        // Each network's key management, for the connections made from wpa_supplicant.conf.
        for (const Wpa::Network &network : std::as_const(guard->m_networks)) {
            const int id = network.id;
            guard->m_control->request(QStringLiteral("GET_NETWORK %1 key_mgmt").arg(id), [guard, id](bool ok, const QString &reply) {
                if (!guard || !ok) {
                    return;
                }
                for (Wpa::Network &known : guard->m_networks) {
                    if (known.id == id) {
                        known.keyManagement = reply.trimmed();
                    }
                }
                Q_EMIT guard->changed();
            });
        }
    });
}

void WifiDevice::connectTo(const Wpa::Variables &variables, const QString &tag, std::function<void(const QString &error)> done)
{
    if (!m_control) {
        done(QStringLiteral("wpa_supplicant isn't running for %1").arg(m_interface));
        return;
    }
    if (m_ownNetwork >= 0) {
        m_control->request(QStringLiteral("REMOVE_NETWORK %1").arg(m_ownNetwork));
        m_ownNetwork = -1;
    }
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("ADD_NETWORK"), [guard, variables, tag, done](bool ok, const QString &reply) {
        if (!guard) {
            return;
        }
        bool number = false;
        const int id = reply.trimmed().toInt(&number);
        if (!ok || !number) {
            done(QStringLiteral("wpa_supplicant couldn't add a network"));
            return;
        }
        guard->m_ownNetwork = id;
        Wpa::Variables all = variables;
        // Marks the network as the daemon's, in wpa_supplicant's own list.
        all.append({QStringLiteral("id_str"), u'"' + tag + u'"'});
        guard->setVariables(id, all, done);
    });
}

void WifiDevice::setVariables(int id, Wpa::Variables variables, std::function<void(const QString &error)> done)
{
    if (variables.isEmpty()) {
        QPointer<WifiDevice> guard(this);
        m_control->request(QStringLiteral("SELECT_NETWORK %1").arg(id), [guard, done](bool ok, const QString &) {
            if (guard) {
                done(ok ? QString() : QStringLiteral("wpa_supplicant couldn't select the network"));
            }
        });
        return;
    }
    const auto [name, value] = variables.takeFirst();
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("SET_NETWORK %1 %2 %3").arg(id).arg(name, value), [guard, id, name, variables, done](bool ok, const QString &) {
        if (!guard) {
            return;
        }
        if (!ok) {
            done(QStringLiteral("wpa_supplicant refused the network's %1").arg(name));
            return;
        }
        guard->setVariables(id, variables, done);
    });
}

void WifiDevice::selectConfigured(int id, std::function<void(const QString &error)> done)
{
    if (!m_control) {
        done(QStringLiteral("wpa_supplicant isn't running for %1").arg(m_interface));
        return;
    }
    if (m_ownNetwork >= 0) {
        m_control->request(QStringLiteral("REMOVE_NETWORK %1").arg(m_ownNetwork));
        m_ownNetwork = -1;
    }
    QPointer<WifiDevice> guard(this);
    m_control->request(QStringLiteral("SELECT_NETWORK %1").arg(id), [guard, done](bool ok, const QString &) {
        if (guard) {
            done(ok ? QString() : QStringLiteral("wpa_supplicant couldn't select the network"));
        }
    });
}

void WifiDevice::disconnectNetwork()
{
    if (!m_control) {
        return;
    }
    if (m_ownNetwork >= 0) {
        m_control->request(QStringLiteral("REMOVE_NETWORK %1").arg(m_ownNetwork));
        m_ownNetwork = -1;
    }
    // Also keeps wpa_supplicant from joining a configured network by itself until asked again.
    m_control->request(QStringLiteral("DISCONNECT"));
}
