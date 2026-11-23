/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

// The daemon on a private bus, with NetworkManagerQt as the client, the way the applet uses it,
// and a fake polkit on the same bus.

#include "daemon.h"
#include "authorizer.h"
#include "backend.h"
#include "dbusobject.h"
#include "rcconf.h"
#include "settingsvalue.h"

#include <NetworkManagerQt/ActiveConnection>
#include <NetworkManagerQt/Connection>
#include <NetworkManagerQt/ConnectionSettings>
#include <NetworkManagerQt/Device>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/Settings>
#include <NetworkManagerQt/WiredDevice>

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusVariant>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QProcess>
#include <QSemaphore>
#include <QSignalSpy>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>
#include <QUuid>
#include <QXmlStreamReader>

#include <Sonic/Logging/Log>

#include <memory>

#include <pwd.h>
#include <unistd.h>

SONIC_LOGGING_COMPONENT("org.sonicde.network.daemon.test")

namespace {
const QString Service = QStringLiteral("org.freedesktop.NetworkManager");
const QString SettingsPath = QStringLiteral("/org/freedesktop/NetworkManager/Settings");
const QString SettingsInterface = QStringLiteral("org.freedesktop.NetworkManager.Settings");
const QString ConnectionInterface = QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection");
const QString PropertiesInterface = QStringLiteral("org.freedesktop.DBus.Properties");
const QString PolkitInterface = QStringLiteral("org.freedesktop.PolicyKit1.Authority");
const QString ModifyOwn = QStringLiteral("org.freedesktop.NetworkManager.settings.modify.own");
const QString ModifySystem = QStringLiteral("org.freedesktop.NetworkManager.settings.modify.system");
const QString Reload = QStringLiteral("org.freedesktop.NetworkManager.reload");

// Polkit's answer, (bba{ss}).
struct AuthorizationResult {
    bool authorized = false;
    bool challenge = false;
    StringMap details;
};

QDBusArgument &operator<<(QDBusArgument &argument, const AuthorizationResult &result)
{
    argument.beginStructure();
    argument << result.authorized << result.challenge << result.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, AuthorizationResult &result)
{
    argument.beginStructure();
    argument >> result.authorized >> result.challenge >> result.details;
    argument.endStructure();
    return argument;
}
}

Q_DECLARE_METATYPE(AuthorizationResult)

namespace {
// What the fake polkit answers, and the checks it was asked for.
class PolkitAnswers {
public:
    void set(const QString &action, Authorizer::Result answer)
    {
        QMutexLocker locker(&m_mutex);
        m_answers.insert(action, answer);
    }
    void reset()
    {
        QMutexLocker locker(&m_mutex);
        m_answers.clear();
        m_checks.clear();
    }
    Authorizer::Result answer(const QString &action, uint flags)
    {
        QMutexLocker locker(&m_mutex);
        m_checks.append({action, flags});
        return m_answers.value(action, Authorizer::Result::Yes);
    }
    QList<QPair<QString, uint>> checks()
    {
        QMutexLocker locker(&m_mutex);
        return m_checks;
    }

private:
    QMutex m_mutex;
    QMap<QString, Authorizer::Result> m_answers;
    QList<QPair<QString, uint>> m_checks;
};

class FakeBackend : public Backend {
public:
    QList<Link> links() const override
    {
        return m_links;
    }
    DefaultRoutes defaultRoutes() const override
    {
        return m_routes;
    }
    QMap<QString, QString> rcConf() const override
    {
        return m_rcConf;
    }
    void reloadRcConf() override
    {
    }
    void poll() override
    {
    }
    // Activation is tested once everything builds on FreeBSD (Joe, 2026-11-20).
    void activate(const QString &, const Activation::Plan &) override
    {
    }
    void deactivate(const QString &) override
    {
    }
    void setInterfaceUp(const QString &, bool) override
    {
    }
    void changeRcConf(const QMap<QString, QString> &set, const QStringList &remove, std::function<void(const QString &)> done) override
    {
        for (const QString &name : remove) {
            m_rcConf.remove(name);
        }
        m_rcConf.insert(set);
        done(QString());
        Q_EMIT changed();
    }
    void startSupplicant(const QString &, std::function<void(const QString &, const QString &)> done) override
    {
        done(QString(), QStringLiteral("no wpa_supplicant in this test"));
    }
    void stopSupplicant(const QString &) override
    {
    }
    QString controlClientDirectory() const override
    {
        return QString();
    }
    bool canHostHotspot(const QString &) override
    {
        return false;
    }
    void startHotspot(const QString &, const Hotspot &, std::function<void(const QString &)> done) override
    {
        done(QStringLiteral("no hotspots in this test"));
    }
    void stopHotspot(const QString &, std::function<void()> done) override
    {
        done();
    }
    void setState(const QList<Link> &links, const DefaultRoutes &routes)
    {
        m_links = links;
        m_routes = routes;
        Q_EMIT changed();
    }
    void setRcConf(const QMap<QString, QString> &rcConf)
    {
        m_rcConf = rcConf;
        Q_EMIT changed();
    }

private:
    QList<Link> m_links;
    DefaultRoutes m_routes;
    QMap<QString, QString> m_rcConf;
};

Link wired(const QString &name, bool carrier, const QList<IpAddress> &ipv4 = {})
{
    Link link;
    link.name = name;
    link.driver = QStringLiteral("em");
    link.hwAddress = QStringLiteral("52:54:00:12:34:%1").arg(name.right(1).toInt() + 10);
    link.mtu = 1500;
    link.speedMbps = 1000;
    link.up = true;
    link.carrier = carrier;
    link.rxBytes = 1000;
    link.txBytes = 2000;
    link.ipv4 = ipv4;
    return link;
}

const IpAddress Eth0Address{QHostAddress(QStringLiteral("192.168.1.10")), 24};
const DefaultRoutes Eth0Routes{{QStringLiteral("em0"), QHostAddress(QStringLiteral("192.168.1.1"))}, {}};

QList<Link> baseLinks()
{
    return {wired(QStringLiteral("em0"), true, {Eth0Address}), wired(QStringLiteral("em1"), false)};
}

// The daemon and polkit, each with its own bus connection, in a thread of their own, as they are
// in their own processes.
class Server : public QThread {
public:
    Server(const QString &address, const QString &storeDirectory, PolkitAnswers *answers)
        : m_address(address)
        , m_storeDirectory(storeDirectory)
        , m_answers(answers)
    {
    }

    FakeBackend *backend = nullptr;
    DBusObject *polkit = nullptr;
    bool started = false;
    QSemaphore ready;

    void setState(const QList<Link> &links, const DefaultRoutes &routes)
    {
        QMetaObject::invokeMethod(
            backend,
            [this, links, routes] {
                backend->setState(links, routes);
            },
            Qt::BlockingQueuedConnection);
    }
    void setRcConf(const QMap<QString, QString> &rcConf)
    {
        QMetaObject::invokeMethod(
            backend,
            [this, rcConf] {
                backend->setRcConf(rcConf);
            },
            Qt::BlockingQueuedConnection);
    }
    QMap<QString, QString> rcConf()
    {
        QMap<QString, QString> result;
        QMetaObject::invokeMethod(
            backend,
            [this, &result] {
                result = backend->rcConf();
            },
            Qt::BlockingQueuedConnection);
        return result;
    }
    void emitPolkitChanged()
    {
        QMetaObject::invokeMethod(
            polkit,
            [this] {
                polkit->emitSignal(PolkitInterface, QStringLiteral("Changed"));
            },
            Qt::BlockingQueuedConnection);
    }

protected:
    void run() override
    {
        {
            QDBusConnection polkitBus = QDBusConnection::connectToBus(m_address, QStringLiteral("fake-polkit"));
            DBusObject authority(polkitBus, QStringLiteral("/org/freedesktop/PolicyKit1/Authority"));
            authority.addMethod(PolkitInterface,
                                QStringLiteral("CheckAuthorization"),
                                QStringLiteral("(sa{sv})sa{ss}us"),
                                QStringLiteral("(bba{ss})"),
                                [this](const QDBusMessage &message) {
                                    const QVariantList arguments = message.arguments();
                                    const Authorizer::Result answer = m_answers->answer(arguments.value(1).toString(), arguments.value(3).toUInt());
                                    const AuthorizationResult result{answer == Authorizer::Result::Yes, answer == Authorizer::Result::Auth, {}};
                                    return message.createReply(QVariant::fromValue(result));
                                });
            authority.addSignal(PolkitInterface, QStringLiteral("Changed"), QString());
            authority.registerOnBus();
            polkitBus.interface()->registerService(QStringLiteral("org.freedesktop.PolicyKit1"));
            polkit = &authority;

            QDBusConnection bus = QDBusConnection::connectToBus(m_address, QStringLiteral("sonic-network-daemon"));
            if (!bus.isConnected()) {
                sonicWarning() << "Couldn't connect to" << m_address << bus.lastError().message();
            }
            FakeBackend fake;
            fake.setState(baseLinks(), Eth0Routes);
            Daemon daemon(bus, &fake, m_storeDirectory);
            backend = &fake;
            started = daemon.start();
            ready.release();
            exec();
        }
        QDBusConnection::disconnectFromBus(QStringLiteral("sonic-network-daemon"));
        QDBusConnection::disconnectFromBus(QStringLiteral("fake-polkit"));
    }

private:
    QString m_address;
    QString m_storeDirectory;
    PolkitAnswers *m_answers;
};

class SignalCounter : public QObject {
    Q_OBJECT

public:
    int count = 0;

public Q_SLOTS:
    void received()
    {
        ++count;
    }
};

NetworkManager::WiredDevice::Ptr wiredDevice(const QString &name)
{
    const auto devices = NetworkManager::networkInterfaces();
    for (const auto &device : devices) {
        if (device->interfaceName() == name) {
            return device.objectCast<NetworkManager::WiredDevice>();
        }
    }
    return {};
}

QDBusMessage call(const QString &path, const QString &interface, const QString &method, const QVariantList &arguments = {})
{
    QDBusMessage message = QDBusMessage::createMethodCall(Service, path, interface, method);
    message.setArguments(arguments);
    return QDBusConnection::systemBus().call(message);
}

QVariant dbusProperty(const QString &path, const QString &interface, const QString &name)
{
    return call(path, PropertiesInterface, QStringLiteral("Get"), {interface, name}).arguments().value(0).value<QDBusVariant>().variant();
}

QString signatureOf(const QVariant &value)
{
    if (value.metaType() == QMetaType::fromType<QDBusArgument>()) {
        return value.value<QDBusArgument>().currentSignature();
    }
    return QString::fromLatin1(QDBusMetaType::typeToSignature(value.metaType()));
}

QString userName()
{
    const passwd *entry = getpwuid(getuid());
    return entry ? QString::fromLocal8Bit(entry->pw_name) : QString();
}

QString newUuid()
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces);
}

VariantMapMap ethernetSettings(const QString &uuid, const QString &id, const QStringList &permissions = {})
{
    VariantMapMap settings;
    settings[QStringLiteral("connection")] = {{QStringLiteral("id"), id},
                                              {QStringLiteral("uuid"), uuid},
                                              {QStringLiteral("type"), QStringLiteral("802-3-ethernet")}};
    if (!permissions.isEmpty()) {
        settings[QStringLiteral("connection")].insert(QStringLiteral("permissions"), permissions);
    }
    settings[QStringLiteral("802-3-ethernet")] = {{QStringLiteral("mtu"), 1500u}};
    settings[QStringLiteral("ipv4")] = {
        {QStringLiteral("method"), QStringLiteral("manual")},
        {QStringLiteral("address-data"),
         QVariant::fromValue(VariantMapList{{{QStringLiteral("address"), QStringLiteral("10.0.0.2")}, {QStringLiteral("prefix"), 24u}}})},
        {QStringLiteral("dns"), QVariant::fromValue(UIntList{0x08080808u})},
        {QStringLiteral("route-metric"), qlonglong(-1)},
    };
    settings[QStringLiteral("ipv6")] = {
        {QStringLiteral("method"), QStringLiteral("manual")},
        {QStringLiteral("addresses"), QVariant::fromValue(QList<Ip6AddressStruct>{{QByteArray(16, '\1'), 64u, QByteArray(16, '\0')}})},
        {QStringLiteral("dns"), QVariant::fromValue(ByteArrayList{QByteArray(16, '\4')})},
    };
    return settings;
}

VariantMapMap wifiSettings(const QString &uuid, uint pskFlags)
{
    VariantMapMap settings;
    settings[QStringLiteral("connection")] = {{QStringLiteral("id"), QStringLiteral("Home")},
                                              {QStringLiteral("uuid"), uuid},
                                              {QStringLiteral("type"), QStringLiteral("802-11-wireless")}};
    settings[QStringLiteral("802-11-wireless")] = {{QStringLiteral("ssid"), QByteArray("Home")}, {QStringLiteral("mode"), QStringLiteral("infrastructure")}};
    settings[QStringLiteral("802-11-wireless-security")] = {{QStringLiteral("key-mgmt"), QStringLiteral("wpa-psk")},
                                                            {QStringLiteral("psk"), QStringLiteral("secret123")},
                                                            {QStringLiteral("psk-flags"), pskFlags}};
    return settings;
}

QString added(const QDBusMessage &reply)
{
    return reply.arguments().value(0).value<QDBusObjectPath>().path();
}

VariantMapMap settingsOf(const QDBusMessage &reply)
{
    QString error;
    return SettingsValue::fromArgument(reply.arguments().value(0), &error).value_or(VariantMapMap());
}
}

class DaemonTest : public QObject {
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void init();
    void manager();
    void devices();
    void ipConfig();
    void carrierChange();
    void deviceAddedAndRemoved();
    void stateFollowsRoutes();
    void settings();
    void agentManager();
    void rcConfConnection();
    void addAndChange();
    void inMemoryConnections();
    void secrets();
    void invalidSettings();
    void permissions();
    void hiddenConnections();
    void storedAcrossRestart();
    void everyPropertyIsReadable();
    void readOnlyProperties();

private:
    void startServer();

    QTemporaryDir m_dir;
    QString m_address;
    QString m_store;
    QProcess m_bus;
    PolkitAnswers m_answers;
    std::unique_ptr<Server> m_server;
};

void DaemonTest::initTestCase()
{
    QVERIFY(m_dir.isValid());
    DBusTypes::registerAll();
    SettingsValue::registerTypes();
    qDBusRegisterMetaType<AuthorizationResult>();

    // The installed policy is included, so a mistake in it stops the bus from starting.
    const QString config = m_dir.filePath(QStringLiteral("bus.conf"));
    QFile file(config);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(QStringLiteral("<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN\"\n"
                              " \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n"
                              "<busconfig>\n"
                              "  <listen>unix:dir=%1</listen>\n"
                              "  <auth>EXTERNAL</auth>\n"
                              "  <policy context=\"default\">\n"
                              "    <allow send_destination=\"*\"/>\n"
                              "    <allow receive_sender=\"*\"/>\n"
                              "    <allow own=\"*\"/>\n"
                              "  </policy>\n"
                              "  <include>%2</include>\n"
                              "</busconfig>\n")
                   .arg(m_dir.path(), QStringLiteral(BUS_POLICY))
                   .toUtf8());
    file.close();

    m_bus.start(QStringLiteral(DBUS_DAEMON), {QStringLiteral("--nofork"), QStringLiteral("--print-address=1"), QStringLiteral("--config-file=") + config});
    QVERIFY(m_bus.waitForStarted());
    QVERIFY2(m_bus.waitForReadyRead(10000), m_bus.readAllStandardError().constData());
    m_address = QString::fromUtf8(m_bus.readLine()).trimmed();
    QVERIFY(!m_address.isEmpty());
    m_store = m_dir.filePath(QStringLiteral("store/connections"));

    // NetworkManagerQt uses the system bus; it must not have connected before this.
    qputenv("DBUS_SYSTEM_BUS_ADDRESS", m_address.toUtf8());
    startServer();
}

void DaemonTest::startServer()
{
    m_server = std::make_unique<Server>(m_address, m_store, &m_answers);
    m_server->start();
    m_server->ready.acquire();
    QVERIFY(m_server->started);
}

void DaemonTest::cleanupTestCase()
{
    if (m_server) {
        m_server->quit();
        m_server->wait();
    }
    m_bus.terminate();
    m_bus.waitForFinished();
}

void DaemonTest::init()
{
    m_answers.reset();
}

void DaemonTest::manager()
{
    QCOMPARE(NetworkManager::version(), QStringLiteral(SONIC_NM_API_VERSION));
    QVERIFY(NetworkManager::checkVersion(1, 16, 0));
    QCOMPARE(NetworkManager::status(), NetworkManager::Connected);
    QCOMPARE(NetworkManager::connectivity(), NetworkManager::Full);
    QVERIFY(NetworkManager::isNetworkingEnabled());
    QVERIFY(NetworkManager::activeConnections().isEmpty());
}

void DaemonTest::devices()
{
    QCOMPARE(NetworkManager::networkInterfaces().size(), 2);

    const auto em0 = wiredDevice(QStringLiteral("em0"));
    QVERIFY(em0);
    QCOMPARE(em0->type(), NetworkManager::Device::Ethernet);
    QCOMPARE(em0->interfaceName(), QStringLiteral("em0"));
    QCOMPARE(em0->driver(), QStringLiteral("em"));
    QCOMPARE(em0->hardwareAddress(), QStringLiteral("52:54:00:12:34:10"));
    QCOMPARE(em0->mtu(), 1500u);
    QCOMPARE(em0->bitRate(), 1000 * 1000);
    QVERIFY(em0->carrier());
    QCOMPARE(em0->state(), NetworkManager::Device::Disconnected);
    QVERIFY(em0->managed());

    const auto em1 = wiredDevice(QStringLiteral("em1"));
    QVERIFY(em1);
    QVERIFY(!em1->carrier());
    QCOMPARE(em1->state(), NetworkManager::Device::Unavailable);
}

void DaemonTest::ipConfig()
{
    const auto em0 = wiredDevice(QStringLiteral("em0"));
    QVERIFY(em0);
    const NetworkManager::IpConfig config = em0->ipV4Config();
    QVERIFY(config.isValid());
    QCOMPARE(config.addresses().size(), 1);
    QCOMPARE(config.addresses().first().ip(), QHostAddress(QStringLiteral("192.168.1.10")));
    QCOMPARE(config.addresses().first().prefixLength(), 24);
    QCOMPARE(config.gateway(), QStringLiteral("192.168.1.1"));

    QVERIFY(!wiredDevice(QStringLiteral("em1"))->ipV4Config().isValid());
}

void DaemonTest::carrierChange()
{
    const auto em1 = wiredDevice(QStringLiteral("em1"));
    QVERIFY(em1);
    QSignalSpy carrier(em1.data(), &NetworkManager::WiredDevice::carrierChanged);
    QSignalSpy state(em1.data(), &NetworkManager::Device::stateChanged);

    m_server->setState({wired(QStringLiteral("em0"), true, {Eth0Address}), wired(QStringLiteral("em1"), true)}, Eth0Routes);
    QVERIFY(carrier.wait());
    QCOMPARE(carrier.first().first().toBool(), true);
    QTRY_COMPARE(state.size(), 1);
    QCOMPARE(state.first().at(0).value<NetworkManager::Device::State>(), NetworkManager::Device::Disconnected);
    QCOMPARE(state.first().at(1).value<NetworkManager::Device::State>(), NetworkManager::Device::Unavailable);
    QCOMPARE(state.first().at(2).value<NetworkManager::Device::StateChangeReason>(), NetworkManager::Device::CarrierReason);
    QCOMPARE(em1->state(), NetworkManager::Device::Disconnected);

    m_server->setState(baseLinks(), Eth0Routes);
    QTRY_COMPARE(em1->state(), NetworkManager::Device::Unavailable);
}

void DaemonTest::deviceAddedAndRemoved()
{
    QSignalSpy added(NetworkManager::notifier(), &NetworkManager::Notifier::deviceAdded);
    QSignalSpy removed(NetworkManager::notifier(), &NetworkManager::Notifier::deviceRemoved);
    const QList<Link> base = baseLinks();

    m_server->setState(base + QList<Link>{wired(QStringLiteral("em2"), true)}, Eth0Routes);
    QVERIFY(added.wait());
    const QString uni = added.first().first().toString();
    QCOMPARE(NetworkManager::findNetworkInterface(uni)->interfaceName(), QStringLiteral("em2"));
    QCOMPARE(NetworkManager::networkInterfaces().size(), 3);

    m_server->setState(base, Eth0Routes);
    QVERIFY(removed.wait());
    QCOMPARE(removed.first().first().toString(), uni);
    QCOMPARE(NetworkManager::networkInterfaces().size(), 2);

    // Paths are never reused, so a client can't mistake a new device for the one that left.
    m_server->setState(base + QList<Link>{wired(QStringLiteral("em2"), true)}, Eth0Routes);
    QTRY_COMPARE(added.size(), 2);
    QVERIFY(added.last().first().toString() != uni);
    m_server->setState(base, Eth0Routes);
    QTRY_COMPARE(removed.size(), 2);
}

void DaemonTest::stateFollowsRoutes()
{
    QSignalSpy status(NetworkManager::notifier(), &NetworkManager::Notifier::statusChanged);

    m_server->setState(baseLinks(), {});
    QTRY_COMPARE(NetworkManager::status(), NetworkManager::ConnectedSiteOnly);
    QTRY_COMPARE(NetworkManager::connectivity(), NetworkManager::Limited);

    const IpAddress linkLocal{QHostAddress(QStringLiteral("169.254.3.4")), 16};
    m_server->setState({wired(QStringLiteral("em0"), true, {linkLocal}), wired(QStringLiteral("em1"), false)}, {});
    QTRY_COMPARE(NetworkManager::status(), NetworkManager::Disconnected);
    QTRY_COMPARE(NetworkManager::connectivity(), NetworkManager::NoConnectivity);

    m_server->setState(baseLinks(), Eth0Routes);
    QTRY_COMPARE(NetworkManager::status(), NetworkManager::Connected);
    QTRY_COMPARE(NetworkManager::connectivity(), NetworkManager::Full);
    QCOMPARE(status.size(), 3);
}

void DaemonTest::settings()
{
    QVERIFY(NetworkManager::listConnections().isEmpty());
    QCOMPARE(NetworkManager::hostname(), QSysInfo::machineHostName());
    QVERIFY(NetworkManager::canModify());
}

void DaemonTest::agentManager()
{
    const QString path = QStringLiteral("/org/freedesktop/NetworkManager/AgentManager");
    const QString interface = QStringLiteral("org.freedesktop.NetworkManager.AgentManager");

    QDBusMessage reply = call(path, interface, QStringLiteral("RegisterWithCapabilities"), {QStringLiteral("org.sonicde.test"), 1u});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    reply = call(path, interface, QStringLiteral("Unregister"));
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    reply = call(path, interface, QStringLiteral("Unregister"));
    QCOMPARE(reply.errorName(), QStringLiteral("org.freedesktop.NetworkManager.AgentManager.NotRegistered"));
    reply = call(path, interface, QStringLiteral("Register"), {QStringLiteral("a/b")});
    QCOMPARE(reply.errorName(), QStringLiteral("org.freedesktop.NetworkManager.AgentManager.InvalidIdentifier"));
}

void DaemonTest::rcConfConnection()
{
    const QString uuid = RcConf::connectionUuid(QStringLiteral("em0"));
    QSignalSpy added(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionAdded);
    QSignalSpy removed(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionRemoved);
    const auto em0 = wiredDevice(QStringLiteral("em0"));
    const auto em1 = wiredDevice(QStringLiteral("em1"));
    QVERIFY(em0 && em1);

    m_server->setRcConf({{QStringLiteral("ifconfig_em0"), QStringLiteral("DHCP")}, {QStringLiteral("ifconfig_em1"), QStringLiteral("inet 10.0.0.2/24")}});
    QTRY_COMPARE(added.size(), 2);
    const NetworkManager::Connection::Ptr connection = NetworkManager::findConnectionByUuid(uuid);
    QVERIFY(connection);
    QCOMPARE(connection->settings()->id(), QStringLiteral("em0 (rc.conf)"));
    QCOMPARE(connection->settings()->interfaceName(), QStringLiteral("em0"));

    // em0 is up with an address, so its connection is active and carries the default route.
    QTRY_COMPARE(em0->state(), NetworkManager::Device::Activated);
    QVERIFY(em0->activeConnection());
    QCOMPARE(em0->activeConnection()->uuid(), uuid);
    QCOMPARE(em0->activeConnection()->connection()->path(), connection->path());
    QCOMPARE(em0->activeConnection()->state(), NetworkManager::ActiveConnection::Activated);
    QVERIFY(em0->activeConnection()->default4());
    QTRY_COMPARE(NetworkManager::activeConnections().size(), 1);
    QTRY_VERIFY(NetworkManager::primaryConnection() && NetworkManager::primaryConnection()->uuid() == uuid);
    QVERIFY(std::any_of(em0->availableConnections().cbegin(), em0->availableConnections().cend(), [&connection](const auto &available) {
        return available->path() == connection->path();
    }));
    // em1 has no carrier: configured, but not active.
    QCOMPARE(em1->state(), NetworkManager::Device::Unavailable);

    // Changing an rc.conf connection writes the interface's variables back.
    QDBusPendingReply<> update = connection->update(connection->settings()->toMap());
    update.waitForFinished();
    QVERIFY2(!update.isError(), qPrintable(update.error().message()));
    QCOMPARE(m_server->rcConf().value(QStringLiteral("ifconfig_em0")), QStringLiteral("DHCP"));
    const NetworkManager::Connection::Ptr em1Connection = NetworkManager::findConnectionByUuid(RcConf::connectionUuid(QStringLiteral("em1")));
    QVERIFY(em1Connection);
    NMVariantMapMap em1Settings = em1Connection->settings()->toMap();
    em1Settings[QStringLiteral("ipv4")] = {{QStringLiteral("method"), QStringLiteral("disabled")}};
    update = em1Connection->update(em1Settings);
    update.waitForFinished();
    QVERIFY2(!update.isError(), qPrintable(update.error().message()));
    QCOMPARE(m_server->rcConf().value(QStringLiteral("ifconfig_em1")), QStringLiteral("up"));

    QSignalSpy state(em0.data(), &NetworkManager::Device::stateChanged);
    m_server->setState({wired(QStringLiteral("em0"), false), wired(QStringLiteral("em1"), false)}, {});
    QTRY_COMPARE(em0->state(), NetworkManager::Device::Unavailable);
    QTRY_VERIFY(NetworkManager::activeConnections().isEmpty());
    QCOMPARE(state.last().at(1).value<NetworkManager::Device::State>(), NetworkManager::Device::Activated);
    QCOMPARE(state.last().at(2).value<NetworkManager::Device::StateChangeReason>(), NetworkManager::Device::CarrierReason);

    m_server->setState(baseLinks(), Eth0Routes);
    QTRY_COMPARE(em0->state(), NetworkManager::Device::Activated);

    // NetworkManagerQt reports a loaded connection's removal twice, so the count isn't checked.
    m_server->setRcConf({});
    QTRY_VERIFY(!removed.isEmpty());
    QTRY_VERIFY(!NetworkManager::findConnectionByUuid(uuid) && !NetworkManager::findConnectionByUuid(RcConf::connectionUuid(QStringLiteral("em1"))));
    QTRY_COMPARE(em0->state(), NetworkManager::Device::Disconnected);
    QTRY_VERIFY(NetworkManager::activeConnections().isEmpty());
}

void DaemonTest::addAndChange()
{
    const QString uuid = newUuid();
    const VariantMapMap settings = ethernetSettings(uuid, QStringLiteral("Office"));
    QSignalSpy addedSpy(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionAdded);

    QDBusMessage reply = call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(settings)});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    const QString path = added(reply);
    QCOMPARE(settingsOf(call(path, ConnectionInterface, QStringLiteral("GetSettings"))), settings);
    QCOMPARE(m_answers.checks(), (QList<QPair<QString, uint>>{{ModifySystem, 1u}}));

    // Stored for root only.
    const QString filename = QDir(m_store).filePath(uuid);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Filename")).toString(), filename);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), false);
    // Owner bits only; group and other get nothing.
    const auto modeBits = [](const QString &file) {
        return int(QFileInfo(file).permissions() & 0x7077);
    };
    QCOMPARE(modeBits(filename), int(QFileDevice::ReadOwner | QFileDevice::WriteOwner));
    QCOMPARE(modeBits(m_store), int(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

    QTRY_VERIFY(addedSpy.size() == 1 && NetworkManager::findConnectionByUuid(uuid));
    const NetworkManager::Connection::Ptr connection = NetworkManager::findConnectionByUuid(uuid);
    QCOMPARE(connection->settings()->id(), QStringLiteral("Office"));
    // Any wired device can use it.
    QTRY_VERIFY(std::any_of(wiredDevice(QStringLiteral("em1"))->availableConnections().cbegin(),
                            wiredDevice(QStringLiteral("em1"))->availableConnections().cend(),
                            [&path](const auto &available) {
                                return available->path() == path;
                            }));

    QSignalSpy updated(connection.data(), &NetworkManager::Connection::updated);
    VariantMapMap renamed = settings;
    renamed[QStringLiteral("connection")][QStringLiteral("id")] = QStringLiteral("Office 2");
    reply = call(path, ConnectionInterface, QStringLiteral("UpdateUnsaved"), {QVariant::fromValue(renamed)});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    QVERIFY(updated.wait());
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), true);
    QCOMPARE(settingsOf(call(path, ConnectionInterface, QStringLiteral("GetSettings"))), renamed);
    QFile file(filename);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(*SettingsValue::deserialize(file.readAll()), settings);
    file.close();

    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Save")).type(), QDBusMessage::ReplyMessage);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), false);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(*SettingsValue::deserialize(file.readAll()), renamed);
    file.close();

    // Update2: an outdated version is refused, empty settings only move the connection.
    const qulonglong version = dbusProperty(path, ConnectionInterface, QStringLiteral("VersionId")).toULongLong();
    reply = call(path,
                 ConnectionInterface,
                 QStringLiteral("Update2"),
                 {QVariant::fromValue(renamed), 0x1u, QVariantMap{{QStringLiteral("version-id"), QVariant::fromValue(version + 5)}}});
    QCOMPARE(reply.errorName(), QStringLiteral("org.freedesktop.NetworkManager.Settings.VersionIdMismatch"));
    reply = call(path, ConnectionInterface, QStringLiteral("Update2"), {QVariant::fromValue(VariantMapMap()), 0x2u, QVariantMap()});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), true);
    QCOMPARE(settingsOf(call(path, ConnectionInterface, QStringLiteral("GetSettings"))), renamed);
    reply = call(path, ConnectionInterface, QStringLiteral("Update2"), {QVariant::fromValue(VariantMapMap()), 0x1u, QVariantMap()});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), false);

    QSignalSpy removed(NetworkManager::settingsNotifier(), &NetworkManager::SettingsNotifier::connectionRemoved);
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
    QVERIFY(removed.wait());
    QCOMPARE(removed.first().first().toString(), path);
    QVERIFY(!QFile::exists(filename));
    QVERIFY(!NetworkManager::findConnectionByUuid(uuid));
}

void DaemonTest::inMemoryConnections()
{
    const QString uuid = newUuid();
    QDBusMessage reply = call(SettingsPath,
                              SettingsInterface,
                              QStringLiteral("AddConnection2"),
                              {QVariant::fromValue(ethernetSettings(uuid, QStringLiteral("Temporary"))), 0x2u, QVariantMap()});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    QCOMPARE(reply.arguments().size(), 2);
    const QString path = added(reply);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Unsaved")).toBool(), true);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Flags")).toUInt(), 0x1u);
    QCOMPARE(dbusProperty(path, ConnectionInterface, QStringLiteral("Filename")).toString(), QString());
    QVERIFY(!QFile::exists(QDir(m_store).filePath(uuid)));

    reply = call(SettingsPath,
                 SettingsInterface,
                 QStringLiteral("AddConnectionUnsaved"),
                 {QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("Also")))});
    QCOMPARE(dbusProperty(added(reply), ConnectionInterface, QStringLiteral("Unsaved")).toBool(), true);

    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
    QCOMPARE(call(added(reply), ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
}

void DaemonTest::secrets()
{
    const QString security = QStringLiteral("802-11-wireless-security");
    const QString system = added(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(wifiSettings(newUuid(), 0))}));
    const QString agent = added(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(wifiSettings(newUuid(), 1))}));
    QVERIFY(!system.isEmpty() && !agent.isEmpty());

    // GetSettings never returns secrets; the ssid stays a byte array.
    const VariantMapMap settings = settingsOf(call(system, ConnectionInterface, QStringLiteral("GetSettings")));
    QVERIFY(!settings.value(security).contains(QStringLiteral("psk")));
    QCOMPARE(settings.value(QStringLiteral("802-11-wireless")).value(QStringLiteral("ssid")).metaType(), QMetaType::fromType<QByteArray>());

    m_answers.reset();
    QCOMPARE(settingsOf(call(system, ConnectionInterface, QStringLiteral("GetSecrets"), {security})).value(security).value(QStringLiteral("psk")).toString(),
             QStringLiteral("secret123"));
    QCOMPARE(m_answers.checks().size(), 1);
    // An agent-owned secret is for the user's agent to keep (step 5), never the daemon.
    QVERIFY(settingsOf(call(agent, ConnectionInterface, QStringLiteral("GetSecrets"), {security})).isEmpty());
    QFile file(dbusProperty(agent, ConnectionInterface, QStringLiteral("Filename")).toString());
    QVERIFY(file.open(QIODevice::ReadOnly));
    QVERIFY(!SettingsValue::deserialize(file.readAll())->value(security).contains(QStringLiteral("psk")));

    // An update without the secret keeps the stored one.
    VariantMapMap renamed = wifiSettings(settings.value(QStringLiteral("connection")).value(QStringLiteral("uuid")).toString(), 0);
    renamed[security].remove(QStringLiteral("psk"));
    renamed[QStringLiteral("connection")][QStringLiteral("id")] = QStringLiteral("Home 2");
    QCOMPARE(call(system, ConnectionInterface, QStringLiteral("Update"), {QVariant::fromValue(renamed)}).type(), QDBusMessage::ReplyMessage);
    QCOMPARE(settingsOf(call(system, ConnectionInterface, QStringLiteral("GetSecrets"), {QString()})).value(security).value(QStringLiteral("psk")).toString(),
             QStringLiteral("secret123"));

    QCOMPARE(call(system, ConnectionInterface, QStringLiteral("ClearSecrets")).type(), QDBusMessage::ReplyMessage);
    QVERIFY(settingsOf(call(system, ConnectionInterface, QStringLiteral("GetSecrets"), {security})).isEmpty());

    QCOMPARE(call(system, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
    QCOMPARE(call(agent, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
}

void DaemonTest::invalidSettings()
{
    const auto add = [](const VariantMapMap &settings) {
        return call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(settings)}).errorName();
    };
    const QString prefix = QStringLiteral("org.freedesktop.NetworkManager.Settings.");

    VariantMapMap noUuid = ethernetSettings(QString(), QStringLiteral("x"));
    noUuid[QStringLiteral("connection")].remove(QStringLiteral("uuid"));
    QCOMPARE(add(noUuid), prefix + QLatin1String("Connection.MissingProperty"));
    QCOMPARE(add(ethernetSettings(QStringLiteral("not-a-uuid"), QStringLiteral("x"))), prefix + QLatin1String("Connection.InvalidProperty"));
    VariantMapMap noConnection = ethernetSettings(newUuid(), QStringLiteral("x"));
    noConnection.remove(QStringLiteral("connection"));
    QCOMPARE(add(noConnection), prefix + QLatin1String("Connection.MissingSetting"));
    VariantMapMap badType = ethernetSettings(newUuid(), QStringLiteral("x"));
    badType[QStringLiteral("ipv4")][QStringLiteral("odd")] = QVariant::fromValue(QDBusObjectPath(QStringLiteral("/x")));
    QCOMPARE(add(badType), prefix + QLatin1String("Connection.InvalidProperty"));

    const QString uuid = newUuid();
    const QString path =
        added(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(ethernetSettings(uuid, QStringLiteral("x")))}));
    QCOMPARE(add(ethernetSettings(uuid, QStringLiteral("y"))), prefix + QLatin1String("UuidExists"));
    const QDBusMessage changedUuid =
        call(path, ConnectionInterface, QStringLiteral("Update"), {QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("x")))});
    QCOMPARE(changedUuid.errorName(), prefix + QLatin1String("Connection.InvalidProperty"));

    const QVariant valid = QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("z")));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection2"), {valid, 0u, QVariantMap()}).errorName(),
             prefix + QLatin1String("InvalidArguments"));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection2"), {valid, 0x3u, QVariantMap()}).errorName(),
             prefix + QLatin1String("InvalidArguments"));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection2"), {valid, 0x1u, QVariantMap{{QStringLiteral("odd"), 1}}}).errorName(),
             prefix + QLatin1String("InvalidArguments"));
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
}

void DaemonTest::permissions()
{
    const QDBusMessage all =
        call(QStringLiteral("/org/freedesktop/NetworkManager"), QStringLiteral("org.freedesktop.NetworkManager"), QStringLiteral("GetPermissions"));
    const StringMap granted = qdbus_cast<StringMap>(all.arguments().value(0));
    QCOMPARE(granted.size(), Authorizer::actions().size());
    for (const QString &action : Authorizer::actions()) {
        QCOMPARE(granted.value(action), QStringLiteral("yes"));
    }
    // Asking for permissions never makes polkit ask the user.
    for (const auto &check : m_answers.checks()) {
        QCOMPARE(check.second, 0u);
    }

    m_answers.set(ModifySystem, Authorizer::Result::No);
    m_answers.set(Reload, Authorizer::Result::Auth);
    const StringMap limited = qdbus_cast<StringMap>(
        call(QStringLiteral("/org/freedesktop/NetworkManager"), QStringLiteral("org.freedesktop.NetworkManager"), QStringLiteral("GetPermissions"))
            .arguments()
            .value(0));
    QCOMPARE(limited.value(ModifySystem), QStringLiteral("no"));
    QCOMPARE(limited.value(Reload), QStringLiteral("auth"));
    QCOMPARE(limited.value(ModifyOwn), QStringLiteral("yes"));

    // A connection for everyone needs modify.system; one for the caller alone, modify.own.
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("x")))})
                 .errorName(),
             QStringLiteral("org.freedesktop.NetworkManager.Settings.PermissionDenied"));
    m_answers.reset();
    m_answers.set(ModifySystem, Authorizer::Result::No);
    m_answers.set(Reload, Authorizer::Result::Auth);
    const QStringList own = {QStringLiteral("user:%1:").arg(userName())};
    const QDBusMessage reply =
        call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("Mine"), own))});
    QCOMPARE(reply.type(), QDBusMessage::ReplyMessage);
    QCOMPARE(m_answers.checks(), (QList<QPair<QString, uint>>{{ModifyOwn, 1u}}));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("ReloadConnections")).errorName(),
             QStringLiteral("org.freedesktop.NetworkManager.Settings.PermissionDenied"));
    m_answers.reset();
    QCOMPARE(call(added(reply), ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);

    // A change in polkit tells clients to ask again.
    SignalCounter counter;
    QDBusConnection::systemBus().connect(Service,
                                         QStringLiteral("/org/freedesktop/NetworkManager"),
                                         QStringLiteral("org.freedesktop.NetworkManager"),
                                         QStringLiteral("CheckPermissions"),
                                         &counter,
                                         SLOT(received()));
    m_server->emitPolkitChanged();
    QTRY_COMPARE(counter.count, 1);
}

void DaemonTest::hiddenConnections()
{
    // A connection for another user, as an administrator's tool would leave it in the store.
    const QString uuid = newUuid();
    const VariantMapMap settings = ethernetSettings(uuid, QStringLiteral("Theirs"), {QStringLiteral("user:someone-else:")});
    QFile file(QDir(m_store).filePath(uuid));
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(SettingsValue::serialize(settings));
    file.close();
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("ReloadConnections")).arguments().value(0).toBool(), true);

    const QString path =
        call(SettingsPath, SettingsInterface, QStringLiteral("GetConnectionByUuid"), {uuid}).arguments().value(0).value<QDBusObjectPath>().path();
    QVERIFY(!path.isEmpty());
    const QString denied = QStringLiteral("org.freedesktop.NetworkManager.Settings.PermissionDenied");
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("GetSettings")).errorName(), denied);
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("GetSecrets"), {QString()}).errorName(), denied);
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Delete")).errorName(), denied);
    QCOMPARE(call(SettingsPath,
                  SettingsInterface,
                  QStringLiteral("AddConnection"),
                  {QVariant::fromValue(ethernetSettings(newUuid(), QStringLiteral("x"), {QStringLiteral("user:someone-else:")}))})
                 .errorName(),
             denied);

    // The file's removal is noticed on the next reload.
    QVERIFY(QFile::remove(file.fileName()));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("ReloadConnections")).arguments().value(0).toBool(), true);
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("GetConnectionByUuid"), {uuid}).errorName(),
             QStringLiteral("org.freedesktop.NetworkManager.Settings.InvalidConnection"));
}

void DaemonTest::storedAcrossRestart()
{
    const QString saved = newUuid();
    const QString unsaved = newUuid();
    const VariantMapMap settings = ethernetSettings(saved, QStringLiteral("Kept"));
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("AddConnection"), {QVariant::fromValue(settings)}).type(), QDBusMessage::ReplyMessage);
    QCOMPARE(
        call(SettingsPath, SettingsInterface, QStringLiteral("AddConnectionUnsaved"), {QVariant::fromValue(ethernetSettings(unsaved, QStringLiteral("Lost")))})
            .type(),
        QDBusMessage::ReplyMessage);

    m_server->quit();
    m_server->wait();
    QTRY_VERIFY(NetworkManager::networkInterfaces().isEmpty());
    startServer();
    QTRY_COMPARE(NetworkManager::networkInterfaces().size(), 2);

    const QString path =
        call(SettingsPath, SettingsInterface, QStringLiteral("GetConnectionByUuid"), {saved}).arguments().value(0).value<QDBusObjectPath>().path();
    QVERIFY(!path.isEmpty());
    QCOMPARE(settingsOf(call(path, ConnectionInterface, QStringLiteral("GetSettings"))), settings);
    QCOMPARE(call(SettingsPath, SettingsInterface, QStringLiteral("GetConnectionByUuid"), {unsaved}).errorName(),
             QStringLiteral("org.freedesktop.NetworkManager.Settings.InvalidConnection"));
    QTRY_VERIFY(NetworkManager::findConnectionByUuid(saved));
    QCOMPARE(call(path, ConnectionInterface, QStringLiteral("Delete")).type(), QDBusMessage::ReplyMessage);
}

void DaemonTest::everyPropertyIsReadable()
{
    // With a connection made from rc.conf, active on em0, so every kind of object is there.
    m_server->setRcConf({{QStringLiteral("ifconfig_em0"), QStringLiteral("DHCP")}});
    QTRY_COMPARE(NetworkManager::activeConnections().size(), 1);

    QStringList paths = {QStringLiteral("/org/freedesktop/NetworkManager"), SettingsPath, QStringLiteral("/org/freedesktop/NetworkManager/AgentManager")};
    const auto devices = NetworkManager::networkInterfaces();
    for (const auto &device : devices) {
        paths.append(device->uni());
        for (const QString &config : {QStringLiteral("Ip4Config"), QStringLiteral("Ip6Config")}) {
            const QString configPath =
                dbusProperty(device->uni(), QStringLiteral("org.freedesktop.NetworkManager.Device"), config).value<QDBusObjectPath>().path();
            if (configPath != QLatin1String("/")) {
                paths.append(configPath);
            }
        }
    }
    for (const auto &connection : NetworkManager::listConnections()) {
        paths.append(connection->path());
    }
    for (const auto &active : NetworkManager::activeConnections()) {
        paths.append(active->path());
    }

    int checked = 0;
    for (const QString &path : std::as_const(paths)) {
        const QDBusMessage introspection = call(path, QStringLiteral("org.freedesktop.DBus.Introspectable"), QStringLiteral("Introspect"));
        QCOMPARE(introspection.type(), QDBusMessage::ReplyMessage);
        QXmlStreamReader xml(introspection.arguments().value(0).toString());
        QString interface;
        while (!xml.atEnd()) {
            if (xml.readNext() != QXmlStreamReader::StartElement) {
                continue;
            }
            const auto attributes = xml.attributes();
            if (xml.name() == QLatin1String("interface")) {
                interface = attributes.value(QLatin1String("name")).toString();
                if (interface.startsWith(QLatin1String("org.freedesktop.DBus."))) {
                    continue;
                }
                const QDBusMessage all = call(path, PropertiesInterface, QStringLiteral("GetAll"), {interface});
                QVERIFY2(all.type() == QDBusMessage::ReplyMessage, qPrintable(path + u' ' + interface));
            } else if (xml.name() == QLatin1String("property")) {
                const QString name = attributes.value(QLatin1String("name")).toString();
                const QDBusMessage reply = call(path, PropertiesInterface, QStringLiteral("Get"), {interface, name});
                QVERIFY2(reply.type() == QDBusMessage::ReplyMessage, qPrintable(path + u' ' + name + u' ' + reply.errorMessage()));
                const QVariant value = reply.arguments().value(0).value<QDBusVariant>().variant();
                QCOMPARE(signatureOf(value), attributes.value(QLatin1String("type")).toString());
                ++checked;
            }
        }
        QVERIFY(!xml.hasError());
    }
    QVERIFY(checked > 0);
    m_server->setRcConf({});
}

void DaemonTest::readOnlyProperties()
{
    const QDBusMessage reply =
        call(QStringLiteral("/org/freedesktop/NetworkManager"),
             PropertiesInterface,
             QStringLiteral("Set"),
             {QStringLiteral("org.freedesktop.NetworkManager"), QStringLiteral("Version"), QVariant::fromValue(QDBusVariant(QStringLiteral("2.0")))});
    QCOMPARE(reply.errorName(), QStringLiteral("org.freedesktop.DBus.Error.PropertyReadOnly"));
    QCOMPARE(NetworkManager::version(), QStringLiteral(SONIC_NM_API_VERSION));
}

QTEST_GUILESS_MAIN(DaemonTest)

#include "daemontest.moc"
