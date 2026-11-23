/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "daemon.h"

#include "activation.h"
#include "dbustypes.h"
#include "rcconf.h"
#include "secrets.h"
#include "settingsvalue.h"

#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QFile>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSettings>
#include <QUuid>

#include <Sonic/Logging/Log>

#include <algorithm>
#include <memory>

#include <nm-dbus-interface.h>

namespace {
const QString Service = QStringLiteral(NM_DBUS_SERVICE);
const QString ManagerPath = QStringLiteral(NM_DBUS_PATH);
const QString ManagerInterface = QStringLiteral(NM_DBUS_INTERFACE);
const QString DeviceInterface = QStringLiteral(NM_DBUS_INTERFACE_DEVICE);
const QString WiredInterface = QStringLiteral(NM_DBUS_INTERFACE_DEVICE_WIRED);
const QString WirelessInterface = QStringLiteral(NM_DBUS_INTERFACE_DEVICE_WIRELESS);
const QString StatisticsInterface = QStringLiteral(NM_DBUS_INTERFACE_DEVICE_STATISTICS);
const QString Ip4ConfigInterface = QStringLiteral(NM_DBUS_INTERFACE_IP4_CONFIG);
const QString Ip6ConfigInterface = QStringLiteral(NM_DBUS_INTERFACE_IP6_CONFIG);
const QString ActiveInterface = QStringLiteral(NM_DBUS_INTERFACE_ACTIVE_CONNECTION);
const QString EthernetType = QStringLiteral("802-3-ethernet");
const QString WifiType = QStringLiteral("802-11-wireless");
const QString WifiSecurity = QStringLiteral("802-11-wireless-security");
const QString WpaSupplicantConf = QStringLiteral("/etc/wpa_supplicant.conf");
// Names the UUIDs of the connections made from wpa_supplicant.conf, so each network keeps its UUID.
const QUuid WpaUuidNamespace(QStringLiteral("{3f9a2c71-5d84-4b6e-9e13-7a0c5d2b8f46}"));

const QString NetworkControl = QStringLiteral("org.freedesktop.NetworkManager.network-control");
const QString EnableDisableNetwork = QStringLiteral("org.freedesktop.NetworkManager.enable-disable-network");
const QString EnableDisableWifi = QStringLiteral("org.freedesktop.NetworkManager.enable-disable-wifi");
const QString WifiScan = QStringLiteral("org.freedesktop.NetworkManager.wifi.scan");

const QString FailedError = QStringLiteral("org.freedesktop.NetworkManager.Failed");
const QString PermissionDeniedError = QStringLiteral("org.freedesktop.NetworkManager.PermissionDenied");
const QString UnknownConnectionError = QStringLiteral("org.freedesktop.NetworkManager.UnknownConnection");
const QString UnknownDeviceError = QStringLiteral("org.freedesktop.NetworkManager.UnknownDevice");
const QString UnmanagedDeviceError = QStringLiteral("org.freedesktop.NetworkManager.UnmanagedDevice");
const QString ConnectionNotAvailableError = QStringLiteral("org.freedesktop.NetworkManager.ConnectionNotAvailable");
const QString ConnectionNotActiveError = QStringLiteral("org.freedesktop.NetworkManager.ConnectionNotActive");
const QString AlreadyEnabledOrDisabledError = QStringLiteral("org.freedesktop.NetworkManager.AlreadyEnabledOrDisabled");
const QString InvalidArgumentsError = QStringLiteral("org.freedesktop.NetworkManager.InvalidArguments");
const QString InvalidPropertyError = QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection.InvalidProperty");
const QString NotActiveError = QStringLiteral("org.freedesktop.NetworkManager.Device.NotActive");
const QString NotSoftwareError = QStringLiteral("org.freedesktop.NetworkManager.Device.NotSoftware");

const QDBusObjectPath NoObject(QStringLiteral("/"));
// As long as NetworkManager waits for DHCP by default (ipv4.dhcp-timeout).
constexpr int ActivationTimeoutMs = 45 * 1000;

// For calls a later version of the daemon will carry out.
DBusObject::Method notYet()
{
    return [](const QDBusMessage &message) {
        return message.createErrorReply(FailedError, QStringLiteral("%1 isn't available on this system yet").arg(message.member()));
    };
}

// For calls the daemon won't carry out on FreeBSD.
DBusObject::Method refused()
{
    return [](const QDBusMessage &message) {
        return message.createErrorReply(FailedError, QStringLiteral("%1 isn't supported on this system").arg(message.member()));
    };
}

bool isSiteAddress(const IpAddress &address)
{
    return !address.address.isLinkLocal() && !address.address.isLoopback();
}

bool hasSiteAddress(const Link &link)
{
    return std::any_of(link.ipv4.cbegin(), link.ipv4.cend(), isSiteAddress) || std::any_of(link.ipv6.cbegin(), link.ipv6.cend(), isSiteAddress);
}

// Whether the interface is as the connection configures it: with an address when it needs one.
bool activationDone(const SettingsService::Connection &connection, const Link &link)
{
    QString error;
    const std::optional<Activation::Plan> plan = Activation::plan(connection.settings, &error);
    return !plan || !plan->needsAddress() || hasSiteAddress(link);
}

// The active connection's reason for a device's reason.
uint activeReason(uint deviceReason)
{
    switch (deviceReason) {
    case NM_DEVICE_STATE_REASON_USER_REQUESTED:
        return NM_ACTIVE_CONNECTION_STATE_REASON_USER_DISCONNECTED;
    case NM_DEVICE_STATE_REASON_CARRIER:
    case NM_DEVICE_STATE_REASON_SLEEPING:
        return NM_ACTIVE_CONNECTION_STATE_REASON_DEVICE_DISCONNECTED;
    case NM_DEVICE_STATE_REASON_CONNECTION_REMOVED:
        return NM_ACTIVE_CONNECTION_STATE_REASON_CONNECTION_REMOVED;
    case NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE:
        return NM_ACTIVE_CONNECTION_STATE_REASON_IP_CONFIG_INVALID;
    case NM_DEVICE_STATE_REASON_NO_SECRETS:
        return NM_ACTIVE_CONNECTION_STATE_REASON_NO_SECRETS;
    default:
        return NM_ACTIVE_CONNECTION_STATE_REASON_NONE;
    }
}

// Wired connections go on wired devices, Wi-Fi connections on Wi-Fi devices.
bool isCompatible(const QString &type, const QString &interfaceName, const Link &link)
{
    const bool kind = link.wireless ? type == WifiType : type == EthernetType;
    return kind && (interfaceName.isEmpty() || interfaceName == link.name);
}

QByteArray connectionSsid(const VariantMapMap &settings)
{
    return settings.value(WifiType).value(QStringLiteral("ssid")).toByteArray();
}

bool isHotspot(const VariantMapMap &settings)
{
    return settings.value(WifiType).value(QStringLiteral("mode")).toString() == QLatin1String("ap");
}

// NetworkManager's default for a shared connection's own address.
const IpAddress DefaultHotspotAddress{QHostAddress(QStringLiteral("10.42.0.1")), 24};

VariantMapList addressData(const QList<IpAddress> &addresses)
{
    VariantMapList data;
    for (const IpAddress &address : addresses) {
        data.append({{QStringLiteral("address"), address.address.toString()}, {QStringLiteral("prefix"), address.prefix}});
    }
    return data;
}

void setUpIpConfig(DBusObject &config, const QString &interface, bool ipv6)
{
    config.set(interface, QStringLiteral("AddressData"), QVariant::fromValue(VariantMapList()));
    config.set(interface, QStringLiteral("RouteData"), QVariant::fromValue(VariantMapList()));
    config.set(interface, QStringLiteral("Gateway"), QString());
    config.set(interface, QStringLiteral("NameserverData"), QVariant::fromValue(VariantMapList()));
    if (ipv6) {
        config.set(interface, QStringLiteral("Nameservers"), QVariant::fromValue(ByteArrayList()));
    } else {
        config.set(interface, QStringLiteral("Nameservers"), QVariant::fromValue(UIntList()));
        config.set(interface, QStringLiteral("WinsServerData"), QStringList());
    }
    config.set(interface, QStringLiteral("Domains"), QStringList());
    config.set(interface, QStringLiteral("Searches"), QStringList());
    config.set(interface, QStringLiteral("DnsOptions"), QStringList());
    config.set(interface, QStringLiteral("DnsPriority"), 0);
}
}

Daemon::Daemon(const QDBusConnection &bus, Backend *backend, const QString &storeDirectory, const QString &configFile, QObject *parent)
    : QObject(parent)
    , m_bus(bus)
    , m_backend(backend)
    , m_authorizer(std::make_unique<Authorizer>(bus))
    , m_agents(std::make_unique<SecretAgents>(bus, m_authorizer.get()))
    , m_settings(std::make_unique<SettingsService>(bus, m_authorizer.get(), storeDirectory))
    , m_configFile(configFile)
{
    DBusTypes::registerAll();
    setUpManager();
    loadConfig();

    connect(&m_statisticsTimer, &QTimer::timeout, m_backend, &Backend::poll);
    connect(&m_checkTimer, &QTimer::timeout, this, &Daemon::checkConnectivity);
    connect(m_backend, &Backend::supplicantConfigChanged, this, [this] {
        for (const auto &device : m_devices) {
            if (device->wifi) {
                device->wifi->refreshNetworks();
            }
        }
    });

    m_settings->setSecretAgents(m_agents.get());
    m_settings->setRcConfWriter([this](const QString &interface, const std::optional<VariantMapMap> &settings, std::function<void(const QString &)> done) {
        writeRcConf(interface, settings, std::move(done));
    });
    connect(m_backend, &Backend::changed, this, &Daemon::update);
    // Queued: update() itself changes the connections made from rc.conf.
    connect(m_settings.get(), &SettingsService::connectionsChanged, this, &Daemon::update, Qt::QueuedConnection);
    connect(m_settings.get(), &SettingsService::reloadRequested, m_backend, &Backend::reloadRcConf);
    connect(m_authorizer.get(), &Authorizer::changed, this, [this] {
        if (m_started) {
            m_manager->emitSignal(ManagerInterface, QStringLiteral("CheckPermissions"));
        }
    });
}

Daemon::~Daemon() = default;

bool Daemon::start()
{
    m_settings->load();
    update();

    bool registered = m_manager->registerOnBus() && m_settings->registerOnBus() && m_agents->registerOnBus();
    for (const auto &device : m_devices) {
        registered = registered && device->object->registerOnBus() && device->ip4->registerOnBus() && device->ip6->registerOnBus();
        if (device->active) {
            registered = registered && device->active->registerOnBus();
        }
        if (device->wifi) {
            device->wifi->registerOnBus();
        }
    }
    if (!registered) {
        return false;
    }
    m_started = true;

    const QDBusReply<QDBusConnectionInterface::RegisterServiceReply> reply =
        m_bus.interface()->registerService(Service, QDBusConnectionInterface::DontQueueService, QDBusConnectionInterface::DontAllowReplacement);
    if (!reply.isValid() || reply.value() != QDBusConnectionInterface::ServiceRegistered) {
        sonicCritical() << "Couldn't take the bus name" << Service << reply.error().message();
        return false;
    }
    sonicInfo() << "Serving" << Service << "with" << m_devices.size() << "devices and" << m_settings->connections().size() << "connections";
    return true;
}

void Daemon::setUpManager()
{
    m_manager = std::make_unique<DBusObject>(m_bus, ManagerPath);
    DBusObject &manager = *m_manager;
    const QString &i = ManagerInterface;

    manager.set(i, QStringLiteral("Version"), QStringLiteral(SONIC_NM_API_VERSION));
    manager.set(i, QStringLiteral("Capabilities"), QVariant::fromValue(UIntList()));
    manager.set(i, QStringLiteral("Devices"), QVariant::fromValue(ObjectPathList()));
    manager.set(i, QStringLiteral("AllDevices"), QVariant::fromValue(ObjectPathList()));
    manager.set(i, QStringLiteral("Checkpoints"), QVariant::fromValue(ObjectPathList()));
    manager.set(i, QStringLiteral("NetworkingEnabled"), true);
    manager.set(i, QStringLiteral("WirelessEnabled"), true);
    manager.setWritable(i, QStringLiteral("WirelessEnabled"), [this](const QDBusMessage &message, const QVariant &value) {
        return setWirelessEnabled(message, value.toBool());
    });
    manager.set(i, QStringLiteral("WirelessHardwareEnabled"), true);
    manager.set(i, QStringLiteral("WwanEnabled"), false);
    manager.set(i, QStringLiteral("WwanHardwareEnabled"), false);
    manager.set(i, QStringLiteral("WimaxEnabled"), false);
    manager.set(i, QStringLiteral("WimaxHardwareEnabled"), false);
    manager.set(i, QStringLiteral("RadioFlags"), 0u);
    manager.set(i, QStringLiteral("ActiveConnections"), QVariant::fromValue(ObjectPathList()));
    manager.set(i, QStringLiteral("PrimaryConnection"), QVariant::fromValue(NoObject));
    manager.set(i, QStringLiteral("PrimaryConnectionType"), QString());
    manager.set(i, QStringLiteral("Metered"), uint(NM_METERED_UNKNOWN));
    manager.set(i, QStringLiteral("ActivatingConnection"), QVariant::fromValue(NoObject));
    manager.set(i, QStringLiteral("Startup"), false);
    manager.set(i, QStringLiteral("State"), uint(NM_STATE_DISCONNECTED));
    manager.set(i, QStringLiteral("Connectivity"), uint(NM_CONNECTIVITY_NONE));
    manager.set(i, QStringLiteral("ConnectivityCheckAvailable"), false);
    manager.set(i, QStringLiteral("ConnectivityCheckEnabled"), false);
    manager.set(i, QStringLiteral("ConnectivityCheckUri"), QString());
    manager.set(i, QStringLiteral("GlobalDnsConfiguration"), QVariantMap());

    manager.addMethod(i, QStringLiteral("GetDevices"), QString(), QStringLiteral("ao"), [this](const QDBusMessage &message) {
        return message.createReply(QVariant::fromValue(devicePaths()));
    });
    manager.addMethod(i, QStringLiteral("GetAllDevices"), QString(), QStringLiteral("ao"), [this](const QDBusMessage &message) {
        return message.createReply(QVariant::fromValue(devicePaths()));
    });
    manager.addMethod(i, QStringLiteral("GetDeviceByIpIface"), QStringLiteral("s"), QStringLiteral("o"), [this](const QDBusMessage &message) {
        const QString name = message.arguments().value(0).toString();
        for (const auto &device : m_devices) {
            if (device->link.name == name) {
                return message.createReply(QVariant::fromValue(device->object->objectPath()));
            }
        }
        return message.createErrorReply(UnknownDeviceError, QStringLiteral("No device found for the requested iface."));
    });
    manager.addMethod(i, QStringLiteral("state"), QString(), QStringLiteral("u"), [this](const QDBusMessage &message) {
        return message.createReply(m_manager->value(ManagerInterface, QStringLiteral("State")));
    });
    manager.addMethod(i, QStringLiteral("CheckConnectivity"), QString(), QStringLiteral("u"), [this](const QDBusMessage &message) {
        if (!connectivityCheckOn()) {
            return message.createReply(m_manager->value(ManagerInterface, QStringLiteral("Connectivity")));
        }
        // Answered when the check that starts now (or already runs) is done.
        message.setDelayedReply(true);
        m_waitingChecks.append(message);
        checkConnectivity();
        return QDBusMessage();
    });
    manager.setWritable(i, QStringLiteral("ConnectivityCheckEnabled"), [this](const QDBusMessage &message, const QVariant &value) {
        const bool enabled = value.toBool();
        return authorize(message, QStringLiteral("org.freedesktop.NetworkManager.enable-disable-connectivity-check"), [this, message, enabled] {
            m_checkEnabled = enabled;
            m_manager->set(ManagerInterface, QStringLiteral("ConnectivityCheckEnabled"), enabled);
            // Kept for the next start, next to the URI.
            if (!m_configFile.isEmpty()) {
                QSettings config(m_configFile, QSettings::IniFormat);
                config.setValue(QStringLiteral("connectivity/enabled"), enabled);
            }
            m_checkedConnectivity = NM_CONNECTIVITY_UNKNOWN;
            if (connectivityCheckOn()) {
                m_checkTimer.start();
                checkConnectivity();
            } else {
                m_checkTimer.stop();
            }
            update();
            return message.createReply();
        });
    });
    manager.addMethod(i, QStringLiteral("GetPermissions"), QString(), QStringLiteral("a{ss}"), [this](const QDBusMessage &message) {
        return permissions(message);
    });
    manager.addMethod(i, QStringLiteral("GetLogging"), QString(), QStringLiteral("ss"), [](const QDBusMessage &message) {
        return message.createReply(QVariantList{QStringLiteral("INFO"), QString()});
    });
    manager.addMethod(i, QStringLiteral("ActivateConnection"), QStringLiteral("ooo"), QStringLiteral("o"), [this](const QDBusMessage &message) {
        const QVariantList arguments = message.arguments();
        return activate(message, arguments.value(0).value<QDBusObjectPath>().path(), arguments.value(1).value<QDBusObjectPath>().path());
    });
    manager.addMethod(i, QStringLiteral("AddAndActivateConnection"), QStringLiteral("a{sa{sv}}oo"), QStringLiteral("oo"), [this](const QDBusMessage &message) {
        return addAndActivate(message, false);
    });
    manager.addMethod(i,
                      QStringLiteral("AddAndActivateConnection2"),
                      QStringLiteral("a{sa{sv}}ooa{sv}"),
                      QStringLiteral("ooa{sv}"),
                      [this](const QDBusMessage &message) {
                          return addAndActivate(message, true);
                      });
    manager.addMethod(i, QStringLiteral("DeactivateConnection"), QStringLiteral("o"), QString(), [this](const QDBusMessage &message) {
        const QString path = message.arguments().value(0).value<QDBusObjectPath>().path();
        for (const auto &device : m_devices) {
            if (device->active && device->active->path() == path) {
                return deactivate(message, *device);
            }
        }
        return message.createErrorReply(ConnectionNotActiveError, QStringLiteral("The connection is not active"));
    });
    manager.addMethod(i, QStringLiteral("Enable"), QStringLiteral("b"), QString(), [this](const QDBusMessage &message) {
        return enable(message, message.arguments().value(0).toBool());
    });
    manager.addMethod(i, QStringLiteral("Sleep"), QStringLiteral("b"), QString(), refused());
    manager.addMethod(i, QStringLiteral("Reload"), QStringLiteral("u"), QString(), refused());
    manager.addMethod(i, QStringLiteral("SetLogging"), QStringLiteral("ss"), QString(), refused());
    manager.addMethod(i, QStringLiteral("CheckpointCreate"), QStringLiteral("aouu"), QStringLiteral("o"), refused());
    manager.addMethod(i, QStringLiteral("CheckpointDestroy"), QStringLiteral("o"), QString(), refused());
    manager.addMethod(i, QStringLiteral("CheckpointRollback"), QStringLiteral("o"), QStringLiteral("a{su}"), refused());
    manager.addMethod(i, QStringLiteral("CheckpointAdjustRollbackTimeout"), QStringLiteral("ou"), QString(), refused());

    manager.addSignal(i, QStringLiteral("CheckPermissions"), QString());
    manager.addSignal(i, QStringLiteral("StateChanged"), QStringLiteral("u"));
    manager.addSignal(i, QStringLiteral("DeviceAdded"), QStringLiteral("o"));
    manager.addSignal(i, QStringLiteral("DeviceRemoved"), QStringLiteral("o"));
}

QDBusMessage Daemon::permissions(const QDBusMessage &message)
{
    const QStringList actions = Authorizer::actions();
    auto result = std::make_shared<StringMap>();
    auto pending = std::make_shared<qsizetype>(actions.size());
    for (const QString &action : actions) {
        m_authorizer->check(message.service(), action, false, [this, message, result, pending, action](Authorizer::Result answer) {
            const QString text = answer == Authorizer::Result::Yes ? QStringLiteral("yes")
                : answer == Authorizer::Result::Auth               ? QStringLiteral("auth")
                                                                   : QStringLiteral("no");
            result->insert(action, text);
            if (--*pending == 0 && message.isReplyRequired()) {
                m_bus.send(message.createReply(QVariant::fromValue(*result)));
            }
        });
    }
    return QDBusMessage();
}

QDBusMessage Daemon::authorize(const QDBusMessage &message, const QString &action, std::function<QDBusMessage()> allowed)
{
    m_authorizer->check(message.service(), action, true, [this, message, allowed = std::move(allowed)](Authorizer::Result result) {
        const QDBusMessage reply = result == Authorizer::Result::Yes
            ? allowed()
            : message.createErrorReply(PermissionDeniedError, QStringLiteral("Not authorized to control networking."));
        if (reply.type() != QDBusMessage::InvalidMessage && message.isReplyRequired()) {
            m_bus.send(reply);
        }
    });
    return QDBusMessage();
}

void Daemon::setUpWifi(Device &device)
{
    DBusObject &object = *device.object;
    const QString path = object.path();
    const QString &i = WirelessInterface;
    object.set(i, QStringLiteral("Mode"), uint(NM_802_11_MODE_INFRA));
    object.set(i, QStringLiteral("AccessPoints"), QVariant::fromValue(ObjectPathList()));
    object.set(i, QStringLiteral("ActiveAccessPoint"), QVariant::fromValue(NoObject));
    object.set(i, QStringLiteral("LastScan"), qlonglong(-1));

    object.addMethod(i, QStringLiteral("GetAccessPoints"), QString(), QStringLiteral("ao"), [this, path](const QDBusMessage &message) {
        Device *device = findDevice(path);
        return message.createReply(QVariant::fromValue(device && device->wifi ? device->wifi->accessPoints() : ObjectPathList()));
    });
    object.addMethod(i, QStringLiteral("GetAllAccessPoints"), QString(), QStringLiteral("ao"), [this, path](const QDBusMessage &message) {
        Device *device = findDevice(path);
        return message.createReply(QVariant::fromValue(device && device->wifi ? device->wifi->accessPoints() : ObjectPathList()));
    });
    object.addMethod(i, QStringLiteral("RequestScan"), QStringLiteral("a{sv}"), QString(), [this, path](const QDBusMessage &message) {
        return authorize(message, WifiScan, [this, message, path] {
            Device *device = findDevice(path);
            if (!device || !device->wifi || !device->wifi->ready()) {
                return message.createErrorReply(NotActiveError, QStringLiteral("Wi-Fi is not available on this device"));
            }
            device->wifi->scan();
            return message.createReply();
        });
    });
    object.addSignal(i, QStringLiteral("AccessPointAdded"), QStringLiteral("o"));
    object.addSignal(i, QStringLiteral("AccessPointRemoved"), QStringLiteral("o"));

    device.wifi = std::make_unique<WifiDevice>(m_bus, m_backend, device.link.name, [this] {
        return QStringLiteral("/org/freedesktop/NetworkManager/AccessPoint/%1").arg(m_nextAccessPoint++);
    });
    WifiDevice *wifi = device.wifi.get();
    connect(wifi, &WifiDevice::accessPointAdded, this, [this, path, wifi](const QDBusObjectPath &accessPoint) {
        if (Device *device = findDevice(path)) {
            device->object->set(WirelessInterface, QStringLiteral("AccessPoints"), QVariant::fromValue(wifi->accessPoints()));
            device->object->emitSignal(WirelessInterface, QStringLiteral("AccessPointAdded"), {QVariant::fromValue(accessPoint)});
        }
    });
    connect(wifi, &WifiDevice::accessPointRemoved, this, [this, path, wifi](const QDBusObjectPath &accessPoint) {
        if (Device *device = findDevice(path)) {
            device->object->set(WirelessInterface, QStringLiteral("AccessPoints"), QVariant::fromValue(wifi->accessPoints()));
            device->object->emitSignal(WirelessInterface, QStringLiteral("AccessPointRemoved"), {QVariant::fromValue(accessPoint)});
        }
    });
    // Queued: these come from wpa_supplicant's replies, and update() may send it more requests.
    connect(wifi, &WifiDevice::changed, this, &Daemon::update, Qt::QueuedConnection);
    connect(wifi, &WifiDevice::wrongKey, this, [this, path] {
        Device *device = findDevice(path);
        if (!device || device->activation.isEmpty() || device->wifiPhase != Device::WifiPhase::Associating) {
            return;
        }
        // The password was wrong: ask the user for a new one.
        sonicInfo() << "Wrong Wi-Fi password on" << device->link.name;
        if (const SettingsService::Connection *connection = m_settings->findByUuid(device->activation)) {
            startWifi(*device, *connection, SecretAgents::AllowInteraction | SecretAgents::RequestNew);
        }
    });
    if (m_wirelessEnabled) {
        wifi->start();
    }
}

QDBusMessage Daemon::setWirelessEnabled(const QDBusMessage &message, bool enabled)
{
    return authorize(message, EnableDisableWifi, [this, message, enabled] {
        if (enabled == m_wirelessEnabled) {
            return message.createReply();
        }
        m_wirelessEnabled = enabled;
        m_manager->set(ManagerInterface, QStringLiteral("WirelessEnabled"), enabled);
        sonicInfo() << "Wi-Fi" << (enabled ? "switched on" : "switched off");
        for (const auto &device : m_devices) {
            if (!device->wifi) {
                continue;
            }
            if (device->hotspot) {
                stopActivation(*device, NM_DEVICE_STATE_REASON_NONE);
                continue;
            }
            if (enabled) {
                m_backend->setInterfaceUp(device->link.name, true);
                device->wifi->start();
                continue;
            }
            device->pendingReason = NM_DEVICE_STATE_REASON_NONE;
            device->activation.clear();
            device->activationTimeout.stop();
            device->wifiPhase = Device::WifiPhase::None;
            device->ipStarted = false;
            m_backend->deactivate(device->link.name);
            device->wifi->stop();
            m_backend->setInterfaceUp(device->link.name, false);
        }
        update();
        return message.createReply();
    });
}

std::unique_ptr<Daemon::Device> Daemon::createDevice(const Link &link)
{
    auto device = std::make_unique<Device>();
    device->object = std::make_unique<DBusObject>(m_bus, QStringLiteral("/org/freedesktop/NetworkManager/Devices/%1").arg(m_nextDevice++));
    device->ip4 = std::make_unique<DBusObject>(m_bus, QStringLiteral("/org/freedesktop/NetworkManager/IP4Config/%1").arg(m_nextIp4Config++));
    device->ip6 = std::make_unique<DBusObject>(m_bus, QStringLiteral("/org/freedesktop/NetworkManager/IP6Config/%1").arg(m_nextIp6Config++));
    setUpIpConfig(*device->ip4, Ip4ConfigInterface, false);
    setUpIpConfig(*device->ip6, Ip6ConfigInterface, true);

    DBusObject &object = *device->object;
    const QString &i = DeviceInterface;
    object.set(i, QStringLiteral("Udi"), link.name);
    object.set(i, QStringLiteral("Path"), QString());
    object.set(i, QStringLiteral("Interface"), link.name);
    object.set(i, QStringLiteral("IpInterface"), QString());
    object.set(i, QStringLiteral("Driver"), link.driver);
    object.set(i, QStringLiteral("DriverVersion"), QString());
    object.set(i, QStringLiteral("FirmwareVersion"), QString());
    object.set(i, QStringLiteral("Capabilities"), uint(NM_DEVICE_CAP_NM_SUPPORTED | NM_DEVICE_CAP_CARRIER_DETECT));
    object.set(i, QStringLiteral("Ip4Address"), 0u);
    object.set(i, QStringLiteral("ActiveConnection"), QVariant::fromValue(NoObject));
    object.set(i, QStringLiteral("Dhcp4Config"), QVariant::fromValue(NoObject));
    object.set(i, QStringLiteral("Dhcp6Config"), QVariant::fromValue(NoObject));
    object.set(i, QStringLiteral("Managed"), true);
    object.set(i, QStringLiteral("Autoconnect"), true);
    object.set(i, QStringLiteral("FirmwareMissing"), false);
    object.set(i, QStringLiteral("NmPluginMissing"), false);
    object.set(i, QStringLiteral("DeviceType"), uint(link.wireless ? NM_DEVICE_TYPE_WIFI : NM_DEVICE_TYPE_ETHERNET));
    object.set(i, QStringLiteral("AvailableConnections"), QVariant::fromValue(ObjectPathList()));
    object.set(i, QStringLiteral("PhysicalPortId"), QString());
    object.set(i, QStringLiteral("Metered"), uint(NM_METERED_UNKNOWN));
    object.set(i, QStringLiteral("LldpNeighbors"), QVariant::fromValue(VariantMapList()));
    object.set(i, QStringLiteral("Real"), true);
    object.set(i, QStringLiteral("Ports"), QVariant::fromValue(ObjectPathList()));
    if (!link.wireless) {
        object.set(WiredInterface, QStringLiteral("S390Subchannels"), QStringList());
    }
    object.set(StatisticsInterface, QStringLiteral("RefreshRateMs"), 0u);

    const QString path = object.path();
    device->activationTimeout.setSingleShot(true);
    device->activationTimeout.setInterval(ActivationTimeoutMs);
    connect(&device->activationTimeout, &QTimer::timeout, this, [this, path] {
        failActivation(path);
    });

    object.setWritable(i, QStringLiteral("Autoconnect"), [this, path](const QDBusMessage &message, const QVariant &value) {
        const bool autoconnect = value.toBool();
        return authorize(message, NetworkControl, [this, message, path, autoconnect] {
            Device *device = findDevice(path);
            if (!device) {
                return message.createErrorReply(UnknownDeviceError, QStringLiteral("The device was removed"));
            }
            device->autoconnect = autoconnect;
            device->object->set(DeviceInterface, QStringLiteral("Autoconnect"), autoconnect);
            return message.createReply();
        });
    });
    object.setWritable(StatisticsInterface, QStringLiteral("RefreshRateMs"), [this, path](const QDBusMessage &message, const QVariant &value) {
        const uint rate = value.toUInt();
        return authorize(message, QStringLiteral("org.freedesktop.NetworkManager.enable-disable-statistics"), [this, message, path, rate] {
            Device *device = findDevice(path);
            if (!device) {
                return message.createErrorReply(UnknownDeviceError, QStringLiteral("The device was removed"));
            }
            device->refreshRate = rate;
            device->object->set(StatisticsInterface, QStringLiteral("RefreshRateMs"), rate);
            updateStatisticsTimer();
            return message.createReply();
        });
    });
    object.addMethod(i, QStringLiteral("Disconnect"), QString(), QString(), [this, path](const QDBusMessage &message) {
        Device *device = findDevice(path);
        if (!device || !device->active) {
            return message.createErrorReply(NotActiveError, QStringLiteral("This device is not active"));
        }
        return deactivate(message, *device);
    });
    object.addMethod(i, QStringLiteral("GetAppliedConnection"), QStringLiteral("u"), QStringLiteral("a{sa{sv}}t"), [this, path](const QDBusMessage &message) {
        Device *device = findDevice(path);
        const SettingsService::Connection *connection =
            device && device->active ? m_settings->findByUuid(device->active->value(ActiveInterface, QStringLiteral("Uuid")).toString()) : nullptr;
        if (!connection) {
            return message.createErrorReply(NotActiveError, QStringLiteral("This device is not active"));
        }
        return message.createReply(
            QVariantList{QVariant::fromValue(Secrets::removed(connection->settings)), QVariant::fromValue(qulonglong(connection->version))});
    });
    // Changing the configuration of an active connection in place comes with a later version.
    object.addMethod(i, QStringLiteral("Reapply"), QStringLiteral("a{sa{sv}}tu"), QString(), notYet());
    object.addMethod(i, QStringLiteral("Delete"), QString(), QString(), [](const QDBusMessage &message) {
        return message.createErrorReply(NotSoftwareError, QStringLiteral("This device is not a software device"));
    });
    object.addSignal(i, QStringLiteral("StateChanged"), QStringLiteral("uuu"));
    if (link.wireless) {
        device->link.name = link.name;
        device->link.wireless = true;
        setUpWifi(*device);
    }
    return device;
}

Daemon::Device *Daemon::findDevice(const QString &path)
{
    for (const auto &device : m_devices) {
        if (device->object->path() == path) {
            return device.get();
        }
    }
    return nullptr;
}

std::variant<Daemon::Device *, QDBusMessage>
Daemon::deviceFor(const QDBusMessage &message, const SettingsService::Connection &connection, const QString &devicePath)
{
    if (connection.type() != EthernetType && connection.type() != WifiType) {
        return message.createErrorReply(ConnectionNotAvailableError,
                                        QStringLiteral("%1 connections can't be activated on this system yet").arg(connection.type()));
    }
    if (!devicePath.isEmpty() && devicePath != NoObject.path()) {
        Device *device = findDevice(devicePath);
        if (!device) {
            return message.createErrorReply(UnknownDeviceError, QStringLiteral("No such device"));
        }
        if (!isCompatible(connection.type(), connection.interfaceName(), device->link)) {
            return message.createErrorReply(ConnectionNotAvailableError, QStringLiteral("The connection is for interface %1").arg(connection.interfaceName()));
        }
        return device;
    }
    // Without a device, the first one that fits, preferring one with its cable plugged in.
    Device *found = nullptr;
    for (const auto &device : m_devices) {
        if (isCompatible(connection.type(), connection.interfaceName(), device->link) && (!found || (!found->link.carrier && device->link.carrier))) {
            found = device.get();
        }
    }
    if (!found) {
        return message.createErrorReply(ConnectionNotAvailableError, QStringLiteral("No device found for this connection"));
    }
    return found;
}

namespace {
// Why the device can't take a connection now, or nothing.
std::optional<QString> unavailable(const Link &link, const WifiDevice *wifi)
{
    if (wifi && !wifi->ready()) {
        return QStringLiteral("Wi-Fi on %1 is switched off or not ready").arg(link.name);
    }
    if (!wifi && !link.carrier) {
        return QStringLiteral("The cable of %1 is unplugged").arg(link.name);
    }
    return std::nullopt;
}
}

QDBusMessage Daemon::activate(const QDBusMessage &message, const QString &connectionPath, const QString &devicePath)
{
    const SettingsService::Connection *connection = m_settings->findByPath(connectionPath);
    if (!connection) {
        return message.createErrorReply(UnknownConnectionError, QStringLiteral("Connection %1 was not found").arg(connectionPath));
    }
    if (const auto denied = m_settings->checkAccess(message, connection->settings)) {
        return *denied;
    }
    if (!m_networkingEnabled) {
        return message.createErrorReply(UnmanagedDeviceError, QStringLiteral("Networking is switched off"));
    }
    auto found = deviceFor(message, *connection, devicePath);
    if (auto *error = std::get_if<QDBusMessage>(&found)) {
        return *error;
    }
    Device *device = std::get<Device *>(found);
    if (isHotspot(connection->settings)) {
        if (const auto problem = hotspotProblem(*device, connection->settings)) {
            return message.createErrorReply(ConnectionNotAvailableError, *problem);
        }
    } else {
        QString problem;
        if (!Activation::plan(connection->settings, &problem)) {
            return message.createErrorReply(ConnectionNotAvailableError, problem);
        }
        if (const auto reason = unavailable(device->link, device->wifi.get())) {
            return message.createErrorReply(ConnectionNotAvailableError, *reason);
        }
    }

    const QString uuid = connection->uuid();
    const QString path = device->object->path();
    return authorize(message, NetworkControl, [this, message, uuid, path] {
        Device *device = findDevice(path);
        const SettingsService::Connection *connection = m_settings->findByUuid(uuid);
        if (!device || !connection) {
            return message.createErrorReply(FailedError, QStringLiteral("The device or connection went away"));
        }
        startActivation(*device, *connection);
        if (!device->active) {
            return message.createErrorReply(FailedError, QStringLiteral("The connection couldn't be activated"));
        }
        return message.createReply(QVariant::fromValue(device->active->objectPath()));
    });
}

QDBusMessage Daemon::addAndActivate(const QDBusMessage &message, bool withOptions)
{
    const QVariantList arguments = message.arguments();
    QString error;
    std::optional<VariantMapMap> settings = SettingsValue::fromArgument(arguments.value(0), &error);
    if (!settings) {
        return message.createErrorReply(InvalidPropertyError, error);
    }

    bool toDisk = true;
    if (withOptions) {
        const QVariantMap options = qdbus_cast<QVariantMap>(arguments.value(3));
        for (auto it = options.cbegin(); it != options.cend(); ++it) {
            if (it.key() == QLatin1String("persist")) {
                const QString persist = it.value().toString();
                if (persist != QLatin1String("disk") && persist != QLatin1String("memory") && persist != QLatin1String("volatile")) {
                    return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Unknown persist value %1").arg(persist));
                }
                toDisk = persist == QLatin1String("disk");
            } else if (it.key() != QLatin1String("bind-activation")) {
                return message.createErrorReply(InvalidArgumentsError, QStringLiteral("Unsupported option %1").arg(it.key()));
            }
        }
    }

    // Like NetworkManager, the daemon fills in what the connection leaves out, from the device
    // and, for Wi-Fi, from the access point the caller chose.
    const QString givenPath = arguments.value(1).value<QDBusObjectPath>().path();
    const Device *given = givenPath != NoObject.path() ? findDevice(givenPath) : nullptr;
    QVariantMap &connectionSetting = (*settings)[QStringLiteral("connection")];
    if (connectionSetting.value(QStringLiteral("type")).toString().isEmpty()) {
        connectionSetting.insert(QStringLiteral("type"), given && given->wifi ? WifiType : EthernetType);
    }
    const QString type = connectionSetting.value(QStringLiteral("type")).toString();
    if (connectionSetting.value(QStringLiteral("uuid")).toString().isEmpty()) {
        connectionSetting.insert(QStringLiteral("uuid"), QUuid::createUuid().toString(QUuid::WithoutBraces));
    }
    if (type == WifiType) {
        QVariantMap &wireless = (*settings)[WifiType];
        const std::optional<Wpa::ScanResult> accessPoint =
            given && given->wifi ? given->wifi->accessPoint(arguments.value(2).value<QDBusObjectPath>().path()) : std::nullopt;
        if (wireless.value(QStringLiteral("ssid")).toByteArray().isEmpty() && accessPoint) {
            wireless.insert(QStringLiteral("ssid"), accessPoint->ssid);
        }
        if (wireless.value(QStringLiteral("ssid")).toByteArray().isEmpty()) {
            return message.createErrorReply(InvalidPropertyError, QStringLiteral("802-11-wireless.ssid: property is missing"));
        }
        if (!settings->contains(WifiSecurity) && accessPoint && !isHotspot(*settings)) {
            const Wpa::Security security = Wpa::security(accessPoint->flags);
            const uint keys = security.wpaFlags | security.rsnFlags;
            QString keyManagement;
            if (keys & NM_802_11_AP_SEC_KEY_MGMT_PSK) {
                keyManagement = QStringLiteral("wpa-psk");
            } else if (keys & NM_802_11_AP_SEC_KEY_MGMT_SAE) {
                keyManagement = QStringLiteral("sae");
            } else if (keys & NM_802_11_AP_SEC_KEY_MGMT_OWE) {
                keyManagement = QStringLiteral("owe");
            }
            if (!keyManagement.isEmpty()) {
                settings->insert(WifiSecurity, {{QStringLiteral("key-mgmt"), keyManagement}});
            }
        }
        if (connectionSetting.value(QStringLiteral("id")).toString().isEmpty()) {
            connectionSetting.insert(QStringLiteral("id"), QString::fromUtf8(wireless.value(QStringLiteral("ssid")).toByteArray()));
        }
    } else {
        if (connectionSetting.value(QStringLiteral("id")).toString().isEmpty()) {
            QStringList ids;
            for (const SettingsService::Connection *existing : m_settings->connections()) {
                ids.append(existing->id());
            }
            int number = 1;
            while (ids.contains(QStringLiteral("Wired connection %1").arg(number))) {
                ++number;
            }
            connectionSetting.insert(QStringLiteral("id"), QStringLiteral("Wired connection %1").arg(number));
        }
        if (type == EthernetType && !settings->contains(EthernetType)) {
            settings->insert(EthernetType, QVariantMap());
        }
    }

    // The checks ActivateConnection makes, before anything is added.
    SettingsService::Connection candidate;
    candidate.settings = *settings;
    auto found = deviceFor(message, candidate, arguments.value(1).value<QDBusObjectPath>().path());
    if (auto *problem = std::get_if<QDBusMessage>(&found)) {
        return *problem;
    }
    Device *device = std::get<Device *>(found);
    if (!m_networkingEnabled) {
        return message.createErrorReply(UnmanagedDeviceError, QStringLiteral("Networking is switched off"));
    }
    if (isHotspot(*settings)) {
        if (const auto problem = hotspotProblem(*device, *settings)) {
            return message.createErrorReply(ConnectionNotAvailableError, *problem);
        }
    } else {
        if (!Activation::plan(*settings, &error)) {
            return message.createErrorReply(ConnectionNotAvailableError, error);
        }
        if (const auto reason = unavailable(device->link, device->wifi.get())) {
            return message.createErrorReply(ConnectionNotAvailableError, *reason);
        }
    }

    const QString devicePath = device->object->path();
    m_settings->addForCaller(message, *settings, toDisk, [this, message, devicePath, withOptions](const QString &path, const QDBusMessage &failure) {
        if (failure.type() != QDBusMessage::InvalidMessage) {
            if (message.isReplyRequired()) {
                m_bus.send(failure);
            }
            return;
        }
        authorize(message, NetworkControl, [this, message, path, devicePath, withOptions] {
            Device *device = findDevice(devicePath);
            const SettingsService::Connection *connection = m_settings->findByPath(path);
            if (!device || !connection) {
                return message.createErrorReply(FailedError, QStringLiteral("The device or connection went away"));
            }
            startActivation(*device, *connection);
            if (!device->active) {
                return message.createErrorReply(FailedError, QStringLiteral("The connection couldn't be activated"));
            }
            QVariantList reply{QVariant::fromValue(QDBusObjectPath(path)), QVariant::fromValue(device->active->objectPath())};
            if (withOptions) {
                reply.append(QVariant::fromValue(QVariantMap()));
            }
            return message.createReply(reply);
        });
    });
    return QDBusMessage();
}

QDBusMessage Daemon::deactivate(const QDBusMessage &message, Device &device)
{
    const QString path = device.object->path();
    return authorize(message, NetworkControl, [this, message, path] {
        Device *device = findDevice(path);
        if (!device || !device->active) {
            return message.createErrorReply(ConnectionNotActiveError, QStringLiteral("The connection is not active"));
        }
        // It stays down until the user brings it up or the cable is plugged in again.
        device->blocked = true;
        stopActivation(*device, NM_DEVICE_STATE_REASON_USER_REQUESTED);
        return message.createReply();
    });
}

QDBusMessage Daemon::enable(const QDBusMessage &message, bool enabled)
{
    if (enabled == m_networkingEnabled) {
        return message.createErrorReply(AlreadyEnabledOrDisabledError, enabled ? QStringLiteral("Already enabled") : QStringLiteral("Already disabled"));
    }
    return authorize(message, EnableDisableNetwork, [this, message, enabled] {
        if (enabled == m_networkingEnabled) {
            return message.createReply();
        }
        m_networkingEnabled = enabled;
        m_manager->set(ManagerInterface, QStringLiteral("NetworkingEnabled"), enabled);
        sonicInfo() << "Networking" << (enabled ? "switched on" : "switched off");

        if (!enabled) {
            for (const auto &device : m_devices) {
                if (device->active) {
                    m_asleep.insert(device->link.name, device->active->value(ActiveInterface, QStringLiteral("Uuid")).toString());
                }
                if (device->hotspot) {
                    stopActivation(*device, NM_DEVICE_STATE_REASON_SLEEPING);
                    continue;
                }
                device->pendingReason = NM_DEVICE_STATE_REASON_SLEEPING;
                device->activation.clear();
                device->activationTimeout.stop();
                device->wifiPhase = Device::WifiPhase::None;
                device->ipStarted = false;
                if (device->wifi) {
                    device->wifi->disconnectNetwork();
                }
                m_backend->deactivate(device->link.name);
                m_backend->setInterfaceUp(device->link.name, false);
            }
            update();
            return message.createReply();
        }

        // Back on: each device gets back the connection it had.
        const QMap<QString, QString> asleep = std::exchange(m_asleep, {});
        for (const auto &device : m_devices) {
            device->pendingReason = NM_DEVICE_STATE_REASON_NOW_MANAGED;
            device->blocked = false;
            m_backend->setInterfaceUp(device->link.name, true);
            // A hotspot's interface came back without wpa_supplicant.
            if (device->wifi && m_wirelessEnabled && !device->wifi->ready()) {
                device->wifi->start();
            }
            if (const SettingsService::Connection *connection = m_settings->findByUuid(asleep.value(device->link.name))) {
                startActivation(*device, *connection);
            }
        }
        update();
        return message.createReply();
    });
}

void Daemon::startActivation(Device &device, const SettingsService::Connection &connection)
{
    if (device.wifi) {
        startWifi(device, connection, SecretAgents::AllowInteraction);
        return;
    }
    QString error;
    const std::optional<Activation::Plan> plan = Activation::plan(connection.settings, &error);
    if (!plan) {
        sonicWarning() << "Can't activate" << connection.id() << "on" << device.link.name << ":" << error;
        return;
    }
    sonicInfo() << "Activating" << connection.id() << "on" << device.link.name;
    device.activation = connection.uuid();
    device.blocked = false;
    device.activationTimeout.start();
    m_backend->activate(device.link.name, *plan);
    update();
}

void Daemon::startWifi(Device &device, const SettingsService::Connection &connection, uint secretFlags)
{
    QString error;
    const bool hotspot = isHotspot(connection.settings);
    if (!hotspot && !Activation::plan(connection.settings, &error)) {
        sonicWarning() << "Can't activate" << connection.id() << "on" << device.link.name << ":" << error;
        return;
    }
    sonicInfo() << "Activating" << connection.id() << "on" << device.link.name;
    const QString uuid = connection.uuid();
    const QString path = device.object->path();
    device.activation = uuid;
    device.blocked = false;
    device.ipStarted = false;

    // A network from wpa_supplicant.conf is already configured there; it only needs selecting.
    if (connection.generated) {
        const QByteArray ssid = connectionSsid(connection.settings);
        const QList<Wpa::Network> networks = device.wifi->configuredNetworks();
        const auto network = std::find_if(networks.cbegin(), networks.cend(), [&ssid](const Wpa::Network &candidate) {
            return candidate.ssid == ssid;
        });
        if (network == networks.cend()) {
            stopActivation(device, NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED);
            return;
        }
        device.wifiPhase = Device::WifiPhase::Associating;
        device.activationTimeout.start();
        device.wifi->selectConfigured(network->id, [this, path, uuid](const QString &error) {
            Device *device = findDevice(path);
            if (!error.isEmpty() && device && device->activation == uuid) {
                sonicWarning() << error;
                stopActivation(*device, NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED);
            }
        });
        update();
        return;
    }

    const QString missing = Wpa::missingSecrets(connection.settings);
    if (missing.isEmpty() && !(secretFlags & SecretAgents::RequestNew)) {
        if (hotspot) {
            startHotspot(device, uuid, connection.settings);
        } else {
            connectWifi(device, uuid, connection.settings);
        }
        return;
    }
    // The password comes from the user's keyring, or the user, through their agent. The timeout
    // waits: typing it takes as long as it takes.
    device.wifiPhase = Device::WifiPhase::Secrets;
    device.activationTimeout.stop();
    update();
    m_agents->getSecrets(connection.settings,
                         connection.path(),
                         missing.isEmpty() ? WifiSecurity : missing,
                         {},
                         secretFlags,
                         {},
                         [this, path, uuid](const std::optional<VariantMapMap> &secrets, const QString &error) {
                             Device *device = findDevice(path);
                             const SettingsService::Connection *connection = m_settings->findByUuid(uuid);
                             if (!device || device->activation != uuid || !connection) {
                                 return;
                             }
                             if (!secrets) {
                                 sonicWarning() << "No Wi-Fi password for" << connection->id() << ":" << error;
                                 stopActivation(*device, NM_DEVICE_STATE_REASON_NO_SECRETS);
                                 return;
                             }
                             const VariantMapMap withSecrets = Secrets::merged(connection->settings, *secrets);
                             if (isHotspot(withSecrets)) {
                                 startHotspot(*device, uuid, withSecrets);
                             } else {
                                 connectWifi(*device, uuid, withSecrets);
                             }
                         });
}

std::optional<QString> Daemon::hotspotProblem(Device &device, const VariantMapMap &settings)
{
    if (!device.wifi) {
        return QStringLiteral("Hotspots need a Wi-Fi device");
    }
    if (!m_wirelessEnabled) {
        return QStringLiteral("Wi-Fi is switched off");
    }
    if (!m_backend->canHostHotspot(device.link.name)) {
        return QStringLiteral("The Wi-Fi card of %1 can't run a hotspot").arg(device.link.name);
    }
    const QString keyManagement = settings.value(WifiSecurity).value(QStringLiteral("key-mgmt")).toString();
    if (settings.contains(WifiSecurity) && keyManagement != QLatin1String("wpa-psk") && keyManagement != QLatin1String("sae")
        && keyManagement != QLatin1String("none")) {
        return QStringLiteral("Hotspots offer WPA2 or WPA3 passwords, or no password");
    }
    if (keyManagement == QLatin1String("none") && settings.value(WifiSecurity).contains(QStringLiteral("wep-key0"))) {
        return QStringLiteral("Hotspots offer WPA2 or WPA3 passwords, or no password");
    }
    const QString method = settings.value(QStringLiteral("ipv4")).value(QStringLiteral("method"), QStringLiteral("shared")).toString();
    if (method != QLatin1String("shared")) {
        return QStringLiteral("A hotspot shares its connection: ipv4.method must be \"shared\"");
    }
    return std::nullopt;
}

void Daemon::startHotspot(Device &device, const QString &uuid, const VariantMapMap &settings)
{
    Hotspot hotspot;
    const QVariantMap wireless = settings.value(WifiType);
    hotspot.ssid = connectionSsid(settings);
    const QString keyManagement = settings.value(WifiSecurity).value(QStringLiteral("key-mgmt")).toString();
    if (keyManagement == QLatin1String("wpa-psk") || keyManagement == QLatin1String("sae")) {
        hotspot.keyManagement = keyManagement;
        hotspot.passphrase = settings.value(WifiSecurity).value(QStringLiteral("psk")).toString();
        // The password goes into hostapd's configuration, a line of its own.
        if (hotspot.passphrase.size() < 8 || hotspot.passphrase.size() > 63 || hotspot.passphrase.contains(u'\n') || hotspot.passphrase.contains(u'\r')) {
            sonicWarning() << "The hotspot's password needs 8 to 63 characters on one line";
            stopActivation(device, NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED);
            return;
        }
    }
    hotspot.band = wireless.value(QStringLiteral("band")).toString();
    hotspot.channel = wireless.value(QStringLiteral("channel")).toUInt();
    const VariantMapList addresses = settings.value(QStringLiteral("ipv4")).value(QStringLiteral("address-data")).value<VariantMapList>();
    hotspot.address = DefaultHotspotAddress;
    if (!addresses.isEmpty()) {
        const QHostAddress address(addresses.first().value(QStringLiteral("address")).toString());
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            hotspot.address = {address, addresses.first().value(QStringLiteral("prefix")).toUInt()};
        }
    }
    // The connection the hotspot shares: whatever carries the default route now.
    const QString uplink = m_backend->defaultRoutes().ipv4.interface;
    if (uplink != device.link.name) {
        hotspot.uplink = uplink;
    }

    sonicInfo() << "Starting a hotspot on" << device.link.name << (hotspot.uplink.isEmpty() ? "without sharing" : "sharing " + hotspot.uplink);
    device.activation = uuid;
    device.hotspot = true;
    device.hotspotUp = false;
    device.rebuilding = true;
    device.wifiPhase = Device::WifiPhase::None;
    device.activationTimeout.start();
    // wpa_supplicant lets go of the card; the hotspot takes its place.
    device.wifi->stop();
    const QString path = device.object->path();
    m_backend->startHotspot(device.link.name, hotspot, [this, path, uuid](const QString &error) {
        Device *device = findDevice(path);
        if (!device) {
            return;
        }
        device->rebuilding = false;
        if (device->activation != uuid || !device->hotspot) {
            return;
        }
        if (!error.isEmpty()) {
            sonicWarning() << "The hotspot didn't start:" << error;
            stopActivation(*device, NM_DEVICE_STATE_REASON_SUPPLICANT_FAILED);
            return;
        }
        device->hotspotUp = true;
        device->activationTimeout.stop();
        update();
    });
    update();
}

void Daemon::connectWifi(Device &device, const QString &uuid, const VariantMapMap &settings)
{
    QString error;
    const std::optional<Wpa::Variables> variables = Wpa::networkVariables(settings, &error);
    if (!variables) {
        sonicWarning() << "Can't configure Wi-Fi on" << device.link.name << ":" << error;
        stopActivation(device, NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED);
        return;
    }
    device.wifiPhase = Device::WifiPhase::Associating;
    device.activationTimeout.start();
    const QString path = device.object->path();
    device.wifi->connectTo(*variables, QStringLiteral("sonic:%1").arg(uuid), [this, path, uuid](const QString &error) {
        Device *device = findDevice(path);
        if (!error.isEmpty() && device && device->activation == uuid) {
            sonicWarning() << error;
            stopActivation(*device, NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED);
        }
    });
    update();
}

void Daemon::stopActivation(Device &device, uint reason)
{
    sonicInfo() << "Deactivating" << device.link.name;
    device.pendingReason = reason;
    device.activation.clear();
    device.activationTimeout.stop();
    device.wifiPhase = Device::WifiPhase::None;
    device.ipStarted = false;
    if (device.hotspot) {
        // The interface becomes a Wi-Fi client again; wpa_supplicant comes back after that.
        device.hotspot = false;
        device.hotspotUp = false;
        device.rebuilding = true;
        const QString path = device.object->path();
        m_backend->stopHotspot(device.link.name, [this, path] {
            Device *device = findDevice(path);
            if (!device) {
                return;
            }
            device->rebuilding = false;
            if (m_networkingEnabled && m_wirelessEnabled) {
                device->wifi->start();
            }
            update();
        });
        update();
        return;
    }
    if (device.wifi) {
        device.wifi->disconnectNetwork();
    }
    m_backend->deactivate(device.link.name);
    update();
}

QList<VariantMapMap> Daemon::wifiConnections() const
{
    QList<VariantMapMap> connections;
    QList<QByteArray> seen;
    for (const auto &device : m_devices) {
        if (!device->wifi) {
            continue;
        }
        const QList<Wpa::Network> networks = device->wifi->configuredNetworks();
        for (const Wpa::Network &network : networks) {
            if (network.ssid.isEmpty() || seen.contains(network.ssid)) {
                continue;
            }
            seen.append(network.ssid);
            VariantMapMap settings;
            settings[QStringLiteral("connection")] = {
                {QStringLiteral("id"), QStringLiteral("%1 (wpa_supplicant.conf)").arg(QString::fromUtf8(network.ssid))},
                {QStringLiteral("uuid"),
                 QUuid::createUuidV5(WpaUuidNamespace, QByteArray("wpa_supplicant/") + network.ssid.toHex()).toString(QUuid::WithoutBraces)},
                {QStringLiteral("type"), WifiType},
                {QStringLiteral("autoconnect"), true},
            };
            settings[WifiType] = {{QStringLiteral("ssid"), network.ssid}, {QStringLiteral("mode"), QStringLiteral("infrastructure")}};
            // Only the kind of security: wpa_supplicant never hands out the password.
            QString keyManagement;
            if (network.keyManagement.contains(QLatin1String("SAE")) && !network.keyManagement.contains(QLatin1String("WPA-PSK"))) {
                keyManagement = QStringLiteral("sae");
            } else if (network.keyManagement.contains(QLatin1String("WPA-PSK"))) {
                keyManagement = QStringLiteral("wpa-psk");
            } else if (network.keyManagement.contains(QLatin1String("WPA-EAP"))) {
                keyManagement = QStringLiteral("wpa-eap");
            } else if (network.keyManagement.contains(QLatin1String("OWE"))) {
                keyManagement = QStringLiteral("owe");
            }
            if (!keyManagement.isEmpty()) {
                settings[WifiSecurity] = {{QStringLiteral("key-mgmt"), keyManagement}};
            }
            settings[QStringLiteral("ipv4")] = {{QStringLiteral("method"), QStringLiteral("auto")}};
            settings[QStringLiteral("ipv6")] = {{QStringLiteral("method"), QStringLiteral("auto")}};
            connections.append(settings);
        }
    }
    return connections;
}

const SettingsService::Connection *Daemon::joinedConnection(const Device &device) const
{
    if (!device.wifi || !device.wifi->associated()) {
        return nullptr;
    }
    const QByteArray ssid = device.wifi->ssid();
    const SettingsService::Connection *found = nullptr;
    for (const SettingsService::Connection *connection : m_settings->connections()) {
        // A stored connection for the network wins over the one made from wpa_supplicant.conf.
        if (connection->type() == WifiType && connectionSsid(connection->settings) == ssid && (!found || found->generated)) {
            found = connection;
        }
    }
    return found;
}

void Daemon::failActivation(const QString &devicePath)
{
    Device *device = findDevice(devicePath);
    if (!device || device->activation.isEmpty()) {
        return;
    }
    sonicWarning() << "No address on" << device->link.name << "in time; giving up";
    device->failedAutoconnect.insert(device->activation);
    // Failed first, as NetworkManager reports it, then disconnected.
    const uint oldState = device->state;
    device->state = NM_DEVICE_STATE_FAILED;
    device->object->set(DeviceInterface,
                        QStringLiteral("StateReason"),
                        QVariant::fromValue(StateReason{NM_DEVICE_STATE_FAILED, NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE}));
    device->object->set(DeviceInterface, QStringLiteral("State"), uint(NM_DEVICE_STATE_FAILED));
    device->object->emitSignal(DeviceInterface,
                               QStringLiteral("StateChanged"),
                               {uint(NM_DEVICE_STATE_FAILED), oldState, uint(NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE)});
    stopActivation(*device, NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE);
}

void Daemon::autoconnect(Device &device)
{
    // rc.conf configures its own interfaces at boot, and wpa_supplicant joins the networks of
    // wpa_supplicant.conf by itself; the daemon brings up the others.
    if (!m_networkingEnabled || !device.autoconnect || device.blocked || device.active || !device.activation.isEmpty()) {
        return;
    }
    if (device.wifi) {
        if (!m_wirelessEnabled || !device.wifi->ready()
            || m_backend->rcConf().value(QStringLiteral("ifconfig_%1").arg(device.link.name)).contains(QLatin1String("WPA"))) {
            return;
        }
    } else if (!device.link.carrier || m_settings->findByUuid(RcConf::connectionUuid(device.link.name))) {
        return;
    }
    const SettingsService::Connection *best = nullptr;
    for (const SettingsService::Connection *connection : m_settings->connections()) {
        const QVariantMap setting = connection->settings.value(QStringLiteral("connection"));
        // A connection for some users only comes up by itself while one of them is logged in;
        // a Wi-Fi network only when a scan found it.
        const bool forUsers = !setting.value(QStringLiteral("permissions")).toStringList().isEmpty();
        if (connection->generated || !isCompatible(connection->type(), connection->interfaceName(), device.link)
            || !setting.value(QStringLiteral("autoconnect"), true).toBool() || (forUsers && !m_agents->hasAgentFor(connection->settings))
            || device.failedAutoconnect.contains(connection->uuid())
            || (device.wifi && device.wifi->bestAccessPoint(connectionSsid(connection->settings)) == NoObject)) {
            continue;
        }
        const auto rank = [](const SettingsService::Connection *candidate) {
            const QVariantMap s = candidate->settings.value(QStringLiteral("connection"));
            return std::pair(s.value(QStringLiteral("autoconnect-priority")).toInt(), s.value(QStringLiteral("timestamp")).toULongLong());
        };
        if (!best || rank(connection) > rank(best)) {
            best = connection;
        }
    }
    if (best) {
        sonicInfo() << "Connecting" << device.link.name << "with" << best->id() << "by itself";
        startActivation(device, *best);
    }
}

void Daemon::updateStatisticsTimer()
{
    uint fastest = 0;
    for (const auto &device : m_devices) {
        if (device->refreshRate && (!fastest || device->refreshRate < fastest)) {
            fastest = device->refreshRate;
        }
    }
    if (!fastest) {
        m_statisticsTimer.stop();
        return;
    }
    // Not more than ten times a second, whatever a client asks for.
    m_statisticsTimer.start(std::max(fastest, 100u));
}

void Daemon::loadConfig()
{
    // [connectivity] uri=, response=, interval= (seconds), enabled=. Without a URI there is no
    // check, and connectivity follows the default route.
    int interval = 300;
    if (!m_configFile.isEmpty() && QFile::exists(m_configFile)) {
        QSettings config(m_configFile, QSettings::IniFormat);
        m_checkUri = config.value(QStringLiteral("connectivity/uri")).toString();
        m_checkResponse = config.value(QStringLiteral("connectivity/response")).toString();
        m_checkEnabled = config.value(QStringLiteral("connectivity/enabled"), true).toBool();
        interval = std::max(config.value(QStringLiteral("connectivity/interval"), 300).toInt(), 60);
    }
    m_checkTimer.setInterval(interval * 1000);
    m_manager->set(ManagerInterface, QStringLiteral("ConnectivityCheckAvailable"), !m_checkUri.isEmpty());
    m_manager->set(ManagerInterface, QStringLiteral("ConnectivityCheckEnabled"), m_checkEnabled);
    m_manager->set(ManagerInterface, QStringLiteral("ConnectivityCheckUri"), m_checkUri);
    if (connectivityCheckOn()) {
        m_network = std::make_unique<QNetworkAccessManager>();
        m_checkTimer.start();
    }
}

bool Daemon::connectivityCheckOn() const
{
    return !m_checkUri.isEmpty() && m_checkEnabled;
}

void Daemon::checkConnectivity()
{
    const DefaultRoutes routes = m_backend->defaultRoutes();
    const bool global = !routes.ipv4.interface.isEmpty() || !routes.ipv6.interface.isEmpty();
    const auto answerWaiting = [this] {
        const QList<QDBusMessage> waiting = std::exchange(m_waitingChecks, {});
        for (const QDBusMessage &message : waiting) {
            m_bus.send(message.createReply(m_manager->value(ManagerInterface, QStringLiteral("Connectivity"))));
        }
    };
    // Without a way out there is nothing to ask; the routes already say how far the network goes.
    if (!connectivityCheckOn() || !global) {
        m_checkedConnectivity = NM_CONNECTIVITY_UNKNOWN;
        update();
        answerWaiting();
        return;
    }
    if (m_checking) {
        return;
    }
    if (!m_network) {
        m_network = std::make_unique<QNetworkAccessManager>();
    }
    m_checking = true;
    QNetworkRequest request{QUrl(m_checkUri)};
    // A captive portal answers with a redirect or a page of its own; neither is followed.
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setTransferTimeout(20 * 1000);
    QNetworkReply *reply = m_network->get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply, answerWaiting] {
        reply->deleteLater();
        m_checking = false;
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        uint connectivity = NM_CONNECTIVITY_LIMITED;
        if (status >= 300 && status < 400) {
            connectivity = NM_CONNECTIVITY_PORTAL;
        } else if (reply->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
            const QByteArray body = reply->readAll();
            connectivity = m_checkResponse.isEmpty() || body.startsWith(m_checkResponse.toUtf8()) ? NM_CONNECTIVITY_FULL : NM_CONNECTIVITY_PORTAL;
        }
        sonicDebug() << "Connectivity check:" << status << reply->errorString() << "->" << connectivity;
        m_checkedConnectivity = connectivity;
        update();
        answerWaiting();
    });
}

void Daemon::writeRcConf(const QString &interface, const std::optional<VariantMapMap> &settings, std::function<void(const QString &error)> done)
{
    std::optional<Activation::Plan> plan;
    if (settings) {
        QString error;
        plan = Activation::plan(*settings, &error);
        if (!plan) {
            done(error);
            return;
        }
    }
    const Activation::RcConfChange change = Activation::rcConfChange(interface, plan, m_backend->rcConf());
    sonicInfo() << "Changing rc.conf for" << interface << ": setting" << change.set << "removing" << change.remove;
    m_backend->changeRcConf(change.set, change.remove, std::move(done));
}

void Daemon::update()
{
    const QList<Link> links = m_backend->links();
    const DefaultRoutes routes = m_backend->defaultRoutes();

    // The connections made from the configuration files come first: the devices' states refer to
    // them. rc.conf's for wired interfaces; Wi-Fi ones are joined through wpa_supplicant.conf.
    QStringList names;
    for (const Link &link : links) {
        if (!link.wireless) {
            names.append(link.name);
        }
    }
    QList<VariantMapMap> generated;
    const QList<RcConf::InterfaceConfig> configs = RcConf::interfaces(m_backend->rcConf(), names);
    for (const RcConf::InterfaceConfig &config : configs) {
        generated.append(RcConf::connectionSettings(config));
    }
    m_settings->setGenerated(QStringLiteral("/etc/rc.conf"), generated);
    m_settings->setGenerated(WpaSupplicantConf, wifiConnections());

    for (auto it = m_devices.begin(); it != m_devices.end();) {
        const QString name = (*it)->link.name;
        const bool present = std::any_of(links.cbegin(), links.cend(), [&name](const Link &link) {
            return link.name == name;
        });
        // An interface being replaced for a hotspot comes back under the same name.
        if (present || (*it)->rebuilding) {
            ++it;
            continue;
        }
        std::unique_ptr<Device> device = std::move(*it);
        it = m_devices.erase(it);
        sonicDebug() << "Device" << name << "removed";
        updateActiveConnection(*device, nullptr, 0, routes, NM_ACTIVE_CONNECTION_STATE_REASON_DEVICE_REMOVED);
        if (m_started) {
            m_manager->set(ManagerInterface, QStringLiteral("Devices"), QVariant::fromValue(devicePaths()));
            m_manager->set(ManagerInterface, QStringLiteral("AllDevices"), QVariant::fromValue(devicePaths()));
            m_manager->emitSignal(ManagerInterface, QStringLiteral("DeviceRemoved"), {QVariant::fromValue(device->object->objectPath())});
        }
    }

    for (const Link &link : links) {
        auto it = std::find_if(m_devices.begin(), m_devices.end(), [&link](const auto &device) {
            return device->link.name == link.name;
        });
        if (it != m_devices.end()) {
            updateDevice(**it, link, routes);
            continue;
        }
        std::unique_ptr<Device> device = createDevice(link);
        Device &added = *device;
        m_devices.push_back(std::move(device));
        updateDevice(added, link, routes);
        sonicDebug() << "Device" << link.name << "added at" << added.object->path();
        if (m_started) {
            added.object->registerOnBus();
            added.ip4->registerOnBus();
            added.ip6->registerOnBus();
            if (added.wifi) {
                added.wifi->registerOnBus();
            }
            m_manager->set(ManagerInterface, QStringLiteral("Devices"), QVariant::fromValue(devicePaths()));
            m_manager->set(ManagerInterface, QStringLiteral("AllDevices"), QVariant::fromValue(devicePaths()));
            m_manager->emitSignal(ManagerInterface, QStringLiteral("DeviceAdded"), {QVariant::fromValue(added.object->objectPath())});
        }
    }

    if (!m_started) {
        m_manager->set(ManagerInterface, QStringLiteral("Devices"), QVariant::fromValue(devicePaths()));
        m_manager->set(ManagerInterface, QStringLiteral("AllDevices"), QVariant::fromValue(devicePaths()));
    }
    updateStatisticsTimer();
    updateManager(routes);
}

void Daemon::updateDevice(Device &device, const Link &link, const DefaultRoutes &routes)
{
    DBusObject &object = *device.object;
    const QString &i = DeviceInterface;

    // A plugged cable clears what a user's disconnect and past failures held back. Wi-Fi has no
    // cable: its link is down whenever it isn't joined to a network.
    const bool carrierChanged = device.link.carrier != link.carrier;
    if (carrierChanged && !link.wireless) {
        device.failedAutoconnect.clear();
    }
    if (!link.carrier && !link.wireless) {
        device.blocked = false;
    }
    device.link = link;

    // What is active: the connection the daemon activated, or the one the system brought up
    // (rc.conf for wired interfaces, wpa_supplicant.conf for Wi-Fi).
    const SettingsService::Connection *configured = m_settings->findByUuid(RcConf::connectionUuid(link.name));
    const SettingsService::Connection *target = nullptr;
    uint activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATED;
    uint state = NM_DEVICE_STATE_UNMANAGED;
    if (m_networkingEnabled && device.wifi) {
        state = NM_DEVICE_STATE_DISCONNECTED;
        if (device.hotspot) {
            target = m_settings->findByUuid(device.activation);
            if (!target) {
                // Taken down from outside update(), which stopActivation() calls itself.
                const QString path = object.path();
                QTimer::singleShot(0, this, [this, path] {
                    if (Device *device = findDevice(path); device && device->hotspot) {
                        stopActivation(*device, NM_DEVICE_STATE_REASON_CONNECTION_REMOVED);
                    }
                });
            } else if (device.hotspotUp) {
                state = NM_DEVICE_STATE_ACTIVATED;
            } else {
                activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
                state = NM_DEVICE_STATE_IP_CONFIG;
            }
        } else if (!m_wirelessEnabled || !device.wifi->ready()) {
            state = NM_DEVICE_STATE_UNAVAILABLE;
            device.activation.clear();
            device.activationTimeout.stop();
            device.wifiPhase = Device::WifiPhase::None;
        } else if (!device.activation.isEmpty()) {
            target = m_settings->findByUuid(device.activation);
            if (!target) {
                device.pendingReason = NM_DEVICE_STATE_REASON_CONNECTION_REMOVED;
                device.activation.clear();
                device.activationTimeout.stop();
                device.wifiPhase = Device::WifiPhase::None;
                device.wifi->disconnectNetwork();
                m_backend->deactivate(link.name);
            } else if (device.wifiPhase == Device::WifiPhase::Secrets) {
                activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
                state = NM_DEVICE_STATE_NEED_AUTH;
            } else if (device.wifi->associated() && device.wifi->ssid() == connectionSsid(target->settings)) {
                // Joined: now the addresses, once.
                if (!device.ipStarted) {
                    QString error;
                    if (const std::optional<Activation::Plan> plan = Activation::plan(target->settings, &error)) {
                        m_backend->activate(link.name, *plan);
                    }
                    device.ipStarted = true;
                }
                if (activationDone(*target, link)) {
                    device.activationTimeout.stop();
                    state = NM_DEVICE_STATE_ACTIVATED;
                } else {
                    activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
                    state = NM_DEVICE_STATE_IP_CONFIG;
                }
            } else {
                // Joining, or joining again after losing the network.
                activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
                state = NM_DEVICE_STATE_CONFIG;
                if (!device.activationTimeout.isActive()) {
                    device.activationTimeout.start();
                }
            }
        } else if (!device.blocked && hasSiteAddress(link)) {
            target = joinedConnection(device);
            if (target) {
                state = NM_DEVICE_STATE_ACTIVATED;
            }
        }
    } else if (m_networkingEnabled) {
        if (!device.activation.isEmpty()) {
            target = m_settings->findByUuid(device.activation);
            if (!target || !link.carrier) {
                device.pendingReason = target ? NM_DEVICE_STATE_REASON_CARRIER : NM_DEVICE_STATE_REASON_CONNECTION_REMOVED;
                device.activation.clear();
                device.activationTimeout.stop();
                m_backend->deactivate(link.name);
                target = nullptr;
            } else if (activationDone(*target, link)) {
                device.activationTimeout.stop();
            } else {
                activeState = NM_ACTIVE_CONNECTION_STATE_ACTIVATING;
            }
        } else if (!device.blocked && configured && link.up && link.carrier && hasSiteAddress(link)) {
            target = configured;
        }
        if (target) {
            state = activeState == NM_ACTIVE_CONNECTION_STATE_ACTIVATING ? NM_DEVICE_STATE_IP_CONFIG : NM_DEVICE_STATE_ACTIVATED;
        } else {
            state = link.carrier ? NM_DEVICE_STATE_DISCONNECTED : NM_DEVICE_STATE_UNAVAILABLE;
        }
    }

    const uint oldState = device.state;
    uint reason = NM_DEVICE_STATE_REASON_NONE;
    if (device.pendingReason) {
        reason = device.pendingReason;
    } else if (oldState != 0 && carrierChanged) {
        reason = NM_DEVICE_STATE_REASON_CARRIER;
    }
    device.pendingReason = 0;
    device.state = state;

    uint flags = 0;
    if (link.up) {
        flags |= NM_DEVICE_INTERFACE_FLAG_UP;
    }
    if (link.carrier) {
        flags |= NM_DEVICE_INTERFACE_FLAG_LOWER_UP | NM_DEVICE_INTERFACE_FLAG_CARRIER;
    }

    ObjectPathList available;
    for (const SettingsService::Connection *connection : m_settings->connections()) {
        if (isCompatible(connection->type(), connection->interfaceName(), link)) {
            available.append(connection->object->objectPath());
        }
    }

    object.set(i, QStringLiteral("Driver"), link.driver);
    object.set(i, QStringLiteral("HwAddress"), link.hwAddress);
    object.set(i, QStringLiteral("Mtu"), link.mtu);
    object.set(i, QStringLiteral("InterfaceFlags"), flags);
    object.set(i, QStringLiteral("AvailableConnections"), QVariant::fromValue(available));
    object.set(i, QStringLiteral("Ip4Config"), QVariant::fromValue(link.ipv4.isEmpty() ? NoObject : device.ip4->objectPath()));
    object.set(i, QStringLiteral("Ip6Config"), QVariant::fromValue(link.ipv6.isEmpty() ? NoObject : device.ip6->objectPath()));
    object.set(i, QStringLiteral("Ip4Connectivity"), uint(link.ipv4.isEmpty() ? NM_CONNECTIVITY_NONE : NM_CONNECTIVITY_UNKNOWN));
    object.set(i, QStringLiteral("Ip6Connectivity"), uint(link.ipv6.isEmpty() ? NM_CONNECTIVITY_NONE : NM_CONNECTIVITY_UNKNOWN));

    if (device.wifi) {
        object.set(WirelessInterface, QStringLiteral("HwAddress"), link.hwAddress);
        object.set(WirelessInterface, QStringLiteral("PermHwAddress"), link.hwAddress);
        object.set(WirelessInterface, QStringLiteral("Bitrate"), device.wifi->bitrate());
        object.set(WirelessInterface, QStringLiteral("AccessPoints"), QVariant::fromValue(device.wifi->accessPoints()));
        object.set(WirelessInterface, QStringLiteral("ActiveAccessPoint"), QVariant::fromValue(device.wifi->activeAccessPoint()));
        object.set(WirelessInterface, QStringLiteral("Mode"), uint(device.hotspot ? NM_802_11_MODE_AP : NM_802_11_MODE_INFRA));
        object.set(WirelessInterface,
                   QStringLiteral("WirelessCapabilities"),
                   device.wifi->capabilities() | (m_backend->canHostHotspot(link.name) ? uint(NM_WIFI_DEVICE_CAP_AP) : 0u));
        object.set(WirelessInterface, QStringLiteral("LastScan"), qlonglong(device.wifi->lastScan()));
    } else {
        object.set(WiredInterface, QStringLiteral("HwAddress"), link.hwAddress);
        object.set(WiredInterface, QStringLiteral("PermHwAddress"), link.hwAddress);
        object.set(WiredInterface, QStringLiteral("Speed"), link.speedMbps);
        object.set(WiredInterface, QStringLiteral("Carrier"), link.carrier);
    }

    object.set(StatisticsInterface, QStringLiteral("RxBytes"), link.rxBytes);
    object.set(StatisticsInterface, QStringLiteral("TxBytes"), link.txBytes);

    device.ip4->set(Ip4ConfigInterface, QStringLiteral("AddressData"), QVariant::fromValue(addressData(link.ipv4)));
    device.ip4->set(Ip4ConfigInterface, QStringLiteral("Gateway"), routes.ipv4.interface == link.name ? routes.ipv4.gateway.toString() : QString());
    device.ip6->set(Ip6ConfigInterface, QStringLiteral("AddressData"), QVariant::fromValue(addressData(link.ipv6)));
    device.ip6->set(Ip6ConfigInterface, QStringLiteral("Gateway"), routes.ipv6.interface == link.name ? routes.ipv6.gateway.toString() : QString());

    // The active connection is in place before the state that refers to it.
    updateActiveConnection(device, target, activeState, routes, activeReason(reason));
    object.set(i, QStringLiteral("StateReason"), QVariant::fromValue(StateReason{state, reason}));
    object.set(i, QStringLiteral("State"), state);

    if (oldState != 0 && oldState != state) {
        sonicDebug() << "Device" << link.name << "state" << oldState << "->" << state << "reason" << reason;
        object.emitSignal(i, QStringLiteral("StateChanged"), {state, oldState, reason});
    }

    if (state == NM_DEVICE_STATE_DISCONNECTED) {
        // Later: autoconnect() starts an activation, which updates every device again.
        const QString path = object.path();
        QTimer::singleShot(0, this, [this, path] {
            if (Device *device = findDevice(path)) {
                autoconnect(*device);
            }
        });
    }
}

void Daemon::updateActiveConnection(Device &device, const SettingsService::Connection *connection, uint state, const DefaultRoutes &routes, uint reason)
{
    if (device.active && (!connection || device.active->value(ActiveInterface, QStringLiteral("Uuid")).toString() != connection->uuid())) {
        sonicDebug() << "Connection" << device.active->value(ActiveInterface, QStringLiteral("Id")).toString() << "deactivated on" << device.link.name;
        device.active->set(ActiveInterface, QStringLiteral("State"), uint(NM_ACTIVE_CONNECTION_STATE_DEACTIVATED));
        device.active->emitSignal(ActiveInterface, QStringLiteral("StateChanged"), {uint(NM_ACTIVE_CONNECTION_STATE_DEACTIVATED), reason});
        device.active.reset();
        device.object->set(DeviceInterface, QStringLiteral("ActiveConnection"), QVariant::fromValue(NoObject));
        device.object->set(DeviceInterface, QStringLiteral("IpInterface"), QString());
    }
    if (!connection) {
        return;
    }

    const bool created = !device.active;
    if (created) {
        device.active =
            std::make_unique<DBusObject>(m_bus, QStringLiteral("/org/freedesktop/NetworkManager/ActiveConnection/%1").arg(m_nextActiveConnection++));
        sonicDebug() << "Connection" << connection->id() << "active on" << device.link.name << "at" << device.active->path();
    }
    const Link &link = device.link;
    uint flags = NM_ACTIVATION_STATE_FLAG_LAYER2_READY;
    if (state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED && !link.ipv4.isEmpty()) {
        flags |= NM_ACTIVATION_STATE_FLAG_IP4_READY;
    }
    if (state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED && !link.ipv6.isEmpty()) {
        flags |= NM_ACTIVATION_STATE_FLAG_IP6_READY;
    }

    DBusObject &active = *device.active;
    const QString &i = ActiveInterface;
    const uint oldState = active.value(i, QStringLiteral("State")).toUInt();
    active.set(i, QStringLiteral("Connection"), QVariant::fromValue(connection->object->objectPath()));
    // For Wi-Fi, the access point: the one joined, or the best one for the network while joining.
    QDBusObjectPath specific = NoObject;
    if (device.wifi) {
        specific = device.wifi->activeAccessPoint();
        if (specific == NoObject) {
            specific = device.wifi->bestAccessPoint(connectionSsid(connection->settings));
        }
    }
    active.set(i, QStringLiteral("SpecificObject"), QVariant::fromValue(specific));
    active.set(i, QStringLiteral("Id"), connection->id());
    active.set(i, QStringLiteral("Uuid"), connection->uuid());
    active.set(i, QStringLiteral("Type"), connection->type());
    active.set(i, QStringLiteral("Devices"), QVariant::fromValue(ObjectPathList{device.object->objectPath()}));
    active.set(i, QStringLiteral("State"), state);
    active.set(i, QStringLiteral("StateFlags"), flags);
    active.set(i, QStringLiteral("Default"), routes.ipv4.interface == link.name);
    active.set(i, QStringLiteral("Default6"), routes.ipv6.interface == link.name);
    active.set(i, QStringLiteral("Ip4Config"), QVariant::fromValue(link.ipv4.isEmpty() ? NoObject : device.ip4->objectPath()));
    active.set(i, QStringLiteral("Ip6Config"), QVariant::fromValue(link.ipv6.isEmpty() ? NoObject : device.ip6->objectPath()));
    active.set(i, QStringLiteral("Dhcp4Config"), QVariant::fromValue(NoObject));
    active.set(i, QStringLiteral("Dhcp6Config"), QVariant::fromValue(NoObject));
    active.set(i, QStringLiteral("Vpn"), false);
    active.set(i, QStringLiteral("Master"), QVariant::fromValue(NoObject));
    active.set(i, QStringLiteral("Controller"), QVariant::fromValue(NoObject));
    if (created) {
        active.addSignal(i, QStringLiteral("StateChanged"), QStringLiteral("uu"));
        if (m_started) {
            active.registerOnBus();
        }
    } else if (oldState != state) {
        active.emitSignal(i, QStringLiteral("StateChanged"), {state, uint(NM_ACTIVE_CONNECTION_STATE_REASON_NONE)});
    }

    device.object->set(DeviceInterface, QStringLiteral("ActiveConnection"), QVariant::fromValue(active.objectPath()));
    device.object->set(DeviceInterface, QStringLiteral("IpInterface"), link.name);
}

void Daemon::updateManager(const DefaultRoutes &routes)
{
    const bool global = !routes.ipv4.interface.isEmpty() || !routes.ipv6.interface.isEmpty();
    const bool site = std::any_of(m_devices.cbegin(), m_devices.cend(), [](const auto &device) {
        return device->link.carrier && hasSiteAddress(device->link);
    });

    ObjectPathList activeConnections;
    const DBusObject *primary = nullptr;
    const DBusObject *activating = nullptr;
    for (const auto &device : m_devices) {
        if (!device->active) {
            continue;
        }
        activeConnections.append(device->active->objectPath());
        if (device->active->value(ActiveInterface, QStringLiteral("State")).toUInt() == NM_ACTIVE_CONNECTION_STATE_ACTIVATING) {
            activating = device->active.get();
            continue;
        }
        const QString name = device->link.name;
        if (name == routes.ipv4.interface || (!primary && name == routes.ipv6.interface)) {
            primary = device->active.get();
        }
    }
    m_manager->set(ManagerInterface, QStringLiteral("ActiveConnections"), QVariant::fromValue(activeConnections));
    m_manager->set(ManagerInterface, QStringLiteral("PrimaryConnection"), QVariant::fromValue(primary ? primary->objectPath() : NoObject));
    m_manager->set(ManagerInterface,
                   QStringLiteral("PrimaryConnectionType"),
                   primary ? primary->value(ActiveInterface, QStringLiteral("Type")).toString() : QString());
    m_manager->set(ManagerInterface, QStringLiteral("ActivatingConnection"), QVariant::fromValue(activating ? activating->objectPath() : NoObject));

    uint state = NM_STATE_DISCONNECTED;
    uint connectivity = NM_CONNECTIVITY_NONE;
    if (!m_networkingEnabled) {
        state = NM_STATE_ASLEEP;
    } else if (global) {
        connectivity = connectivityCheckOn() && m_checkedConnectivity != NM_CONNECTIVITY_UNKNOWN ? m_checkedConnectivity : uint(NM_CONNECTIVITY_FULL);
        state = connectivity == NM_CONNECTIVITY_FULL ? NM_STATE_CONNECTED_GLOBAL : NM_STATE_CONNECTED_SITE;
    } else if (site) {
        state = NM_STATE_CONNECTED_SITE;
        connectivity = NM_CONNECTIVITY_LIMITED;
    } else if (activating) {
        state = NM_STATE_CONNECTING;
    }
    const uint oldState = m_manager->value(ManagerInterface, QStringLiteral("State")).toUInt();
    // A new way out is checked right away, not at the next interval.
    if (global && !m_wasGlobal && connectivityCheckOn()) {
        QTimer::singleShot(0, this, &Daemon::checkConnectivity);
    }
    m_wasGlobal = global;

    m_manager->set(ManagerInterface, QStringLiteral("Connectivity"), connectivity);
    m_manager->set(ManagerInterface, QStringLiteral("State"), state);
    if (m_started && oldState != state) {
        sonicDebug() << "State" << oldState << "->" << state;
        m_manager->emitSignal(ManagerInterface, QStringLiteral("StateChanged"), {state});
    }
}

ObjectPathList Daemon::devicePaths() const
{
    ObjectPathList paths;
    for (const auto &device : m_devices) {
        paths.append(device->object->objectPath());
    }
    return paths;
}
