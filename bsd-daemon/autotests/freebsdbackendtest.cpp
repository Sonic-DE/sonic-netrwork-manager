/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "freebsdbackend.h"

#include <QTest>

#include <Sonic/Logging/Log>

#include <sys/types.h>

#include <sys/socket.h>

#include <net/if.h>
#include <net/route.h>

SONIC_LOGGING_COMPONENT("org.sonicde.network.daemon.test")

class FreeBSDBackendTest : public QObject {
    Q_OBJECT

private Q_SLOTS:
    void stateChangeMessages_data();
    void stateChangeMessages();
    void shortMessages();
    void managedInterfaces_data();
    void managedInterfaces();
    void readsSystemState();
};

void FreeBSDBackendTest::stateChangeMessages_data()
{
    QTest::addColumn<int>("type");
    QTest::addColumn<bool>("change");

    QTest::newRow("route added") << RTM_ADD << true;
    QTest::newRow("route deleted") << RTM_DELETE << true;
    QTest::newRow("route changed") << RTM_CHANGE << true;
    QTest::newRow("interface info") << RTM_IFINFO << true;
    QTest::newRow("address added") << RTM_NEWADDR << true;
    QTest::newRow("address deleted") << RTM_DELADDR << true;
    QTest::newRow("interface announced") << RTM_IFANNOUNCE << true;
    QTest::newRow("route lookup") << RTM_GET << false;
    QTest::newRow("lookup miss") << RTM_MISS << false;
    QTest::newRow("multicast address") << RTM_NEWMADDR << false;
}

void FreeBSDBackendTest::stateChangeMessages()
{
    QFETCH(int, type);
    QFETCH(bool, change);

    rt_msghdr message = {};
    message.rtm_msglen = sizeof(message);
    message.rtm_version = RTM_VERSION;
    message.rtm_type = u_char(type);
    QCOMPARE(FreeBSDBackend::isStateChange(reinterpret_cast<const char *>(&message), sizeof(message)), change);

    message.rtm_version = RTM_VERSION + 1;
    QVERIFY(!FreeBSDBackend::isStateChange(reinterpret_cast<const char *>(&message), sizeof(message)));
}

void FreeBSDBackendTest::shortMessages()
{
    rt_msghdr message = {};
    message.rtm_version = RTM_VERSION;
    message.rtm_type = RTM_IFINFO;
    QVERIFY(!FreeBSDBackend::isStateChange(reinterpret_cast<const char *>(&message), 3));
    QVERIFY(FreeBSDBackend::isStateChange(reinterpret_cast<const char *>(&message), 4));
}

void FreeBSDBackendTest::managedInterfaces_data()
{
    QTest::addColumn<QString>("name");
    QTest::addColumn<bool>("managed");

    QTest::newRow("virtio") << QStringLiteral("vtnet0") << true;
    QTest::newRow("intel") << QStringLiteral("em1") << true;
    QTest::newRow("realtek") << QStringLiteral("re0") << true;
    QTest::newRow("usb") << QStringLiteral("ue0") << true;
    QTest::newRow("loopback") << QStringLiteral("lo0") << false;
    QTest::newRow("epair") << QStringLiteral("epair0a") << false;
    QTest::newRow("bridge") << QStringLiteral("bridge0") << false;
    QTest::newRow("tunnel") << QStringLiteral("tun0") << false;
    QTest::newRow("tap") << QStringLiteral("tap3") << false;
    QTest::newRow("pf log") << QStringLiteral("pflog0") << false;
    QTest::newRow("ipsec") << QStringLiteral("enc0") << false;
    QTest::newRow("wifi") << QStringLiteral("wlan0") << true;
}

void FreeBSDBackendTest::managedInterfaces()
{
    QFETCH(QString, name);
    QFETCH(bool, managed);
    QCOMPARE(FreeBSDBackend::isManaged(name), managed);
}

void FreeBSDBackendTest::readsSystemState()
{
    FreeBSDBackend backend;
    QVERIFY(backend.open());
    const QList<Link> links = backend.links();
    for (const Link &link : links) {
        QVERIFY(FreeBSDBackend::isManaged(link.name));
        QVERIFY(!link.driver.isEmpty());
        QCOMPARE(link.hwAddress.size(), 17);
        QVERIFY(link.mtu > 0);
        QVERIFY(if_nametoindex(link.name.toLocal8Bit().constData()) > 0);
        for (const IpAddress &address : link.ipv6) {
            QVERIFY(address.address.scopeId().isEmpty());
        }
    }
    const DefaultRoutes routes = backend.defaultRoutes();
    if (!routes.ipv4.interface.isEmpty()) {
        QCOMPARE(routes.ipv4.gateway.protocol(), QAbstractSocket::IPv4Protocol);
    }
    if (!routes.ipv6.interface.isEmpty()) {
        QCOMPARE(routes.ipv6.gateway.protocol(), QAbstractSocket::IPv6Protocol);
    }
}

QTEST_GUILESS_MAIN(FreeBSDBackendTest)

#include "freebsdbackendtest.moc"
