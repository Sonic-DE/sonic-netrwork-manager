/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

// rc.conf parsing, the secrets rules and stored settings, without a bus.

#include "rcconf.h"
#include "secrets.h"
#include "settingsvalue.h"

#include <QDBusMetaType>
#include <QTest>
#include <QUuid>

#include <Sonic/Logging/Log>

SONIC_LOGGING_COMPONENT("org.sonicde.network.daemon.test")

using Config = RcConf::InterfaceConfig;

class SettingsTest : public QObject {
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void sysrcOutput();
    void interfaces_data();
    void interfaces();
    void defaultIfconfig();
    void defaultRouters();
    void connectionSettings();
    void stableUuids();
    void secretsRemoved();
    void secretsOnly();
    void systemOwnedSecrets();
    void previousSecrets();
    void storedSettingsKeepTypes();
    void unreadableData();
};

namespace {
IpAddress address(const char *text, uint prefix)
{
    return IpAddress{QHostAddress(QString::fromLatin1(text)), prefix};
}

VariantMapMap wifiSettings(uint pskFlags)
{
    VariantMapMap settings;
    settings[QStringLiteral("connection")] = {{QStringLiteral("id"), QStringLiteral("Home")},
                                              {QStringLiteral("uuid"), QStringLiteral("8a1b2c3d-1111-4222-8333-444455556666")},
                                              {QStringLiteral("type"), QStringLiteral("802-11-wireless")}};
    settings[QStringLiteral("802-11-wireless")] = {{QStringLiteral("ssid"), QByteArray("Home")}};
    settings[QStringLiteral("802-11-wireless-security")] = {{QStringLiteral("key-mgmt"), QStringLiteral("wpa-psk")},
                                                            {QStringLiteral("psk"), QStringLiteral("secret123")},
                                                            {QStringLiteral("psk-flags"), pskFlags}};
    return settings;
}

VariantMapMap vpnAndWireguardSettings()
{
    VariantMapMap settings;
    settings[QStringLiteral("connection")] = {{QStringLiteral("id"), QStringLiteral("Office")}};
    settings[QStringLiteral("vpn")] = {
        {QStringLiteral("data"), QVariant::fromValue(StringMap{{QStringLiteral("password-flags"), QStringLiteral("1")}})},
        {QStringLiteral("secrets"),
         QVariant::fromValue(StringMap{{QStringLiteral("password"), QStringLiteral("p")}, {QStringLiteral("cert-pass"), QStringLiteral("c")}})},
    };
    settings[QStringLiteral("wireguard")] = {
        {QStringLiteral("private-key"), QStringLiteral("private")},
        {QStringLiteral("peers"),
         QVariant::fromValue(
             VariantMapList{{{QStringLiteral("public-key"), QStringLiteral("peer1")}, {QStringLiteral("preshared-key"), QStringLiteral("shared1")}},
                            {{QStringLiteral("public-key"), QStringLiteral("peer2")},
                             {QStringLiteral("preshared-key"), QStringLiteral("shared2")},
                             {QStringLiteral("preshared-key-flags"), 1u}}})},
    };
    return settings;
}
}

void SettingsTest::initTestCase()
{
    SettingsValue::registerTypes();
}

void SettingsTest::sysrcOutput()
{
    const QMap<QString, QString> variables =
        RcConf::parseSysrc(QStringLiteral("hostname: ghost\nifconfig_vtnet0: DHCP\nifconfig_em0: inet 10.0.0.2 netmask 255.255.255.0\nnot a variable\n"));
    QCOMPARE(variables.value(QStringLiteral("hostname")), QStringLiteral("ghost"));
    QCOMPARE(variables.value(QStringLiteral("ifconfig_vtnet0")), QStringLiteral("DHCP"));
    QCOMPARE(variables.value(QStringLiteral("ifconfig_em0")), QStringLiteral("inet 10.0.0.2 netmask 255.255.255.0"));
    QCOMPARE(variables.size(), 3);
}

void SettingsTest::interfaces_data()
{
    QTest::addColumn<QString>("line");
    QTest::addColumn<QString>("ipv6Line");
    QTest::addColumn<int>("ipv4");
    QTest::addColumn<QList<IpAddress>>("ipv4Addresses");
    QTest::addColumn<int>("ipv6");
    QTest::addColumn<QList<IpAddress>>("ipv6Addresses");

    const int none = int(Config::Ipv4::None);
    const int dhcp = int(Config::Ipv4::Dhcp);
    const int static4 = int(Config::Ipv4::Static);
    const int ignore = int(Config::Ipv6::Ignore);
    const int autoconf = int(Config::Ipv6::Auto);
    const int static6 = int(Config::Ipv6::Static);

    QTest::newRow("dhcp") << QStringLiteral("DHCP") << QString() << dhcp << QList<IpAddress>() << ignore << QList<IpAddress>();
    QTest::newRow("syncdhcp") << QStringLiteral("SYNCDHCP") << QString() << dhcp << QList<IpAddress>() << ignore << QList<IpAddress>();
    QTest::newRow("lower case") << QStringLiteral("dhcp") << QString() << dhcp << QList<IpAddress>() << ignore << QList<IpAddress>();
    QTest::newRow("dotted netmask") << QStringLiteral("inet 192.168.1.5 netmask 255.255.255.0") << QString() << static4
                                    << QList<IpAddress>{address("192.168.1.5", 24)} << ignore << QList<IpAddress>();
    QTest::newRow("hex netmask") << QStringLiteral("inet 10.1.2.3 netmask 0xffff0000") << QString() << static4 << QList<IpAddress>{address("10.1.2.3", 16)}
                                 << ignore << QList<IpAddress>();
    QTest::newRow("cidr") << QStringLiteral("inet 172.16.0.9/20") << QString() << static4 << QList<IpAddress>{address("172.16.0.9", 20)} << ignore
                          << QList<IpAddress>();
    QTest::newRow("classful") << QStringLiteral("inet 10.0.0.1") << QString() << static4 << QList<IpAddress>{address("10.0.0.1", 8)} << ignore
                              << QList<IpAddress>();
    QTest::newRow("up only") << QStringLiteral("up") << QString() << none << QList<IpAddress>() << ignore << QList<IpAddress>();
    QTest::newRow("router advertisements") << QStringLiteral("DHCP") << QStringLiteral("inet6 accept_rtadv") << dhcp << QList<IpAddress>() << autoconf
                                           << QList<IpAddress>();
    QTest::newRow("static ipv6") << QString() << QStringLiteral("inet6 2001:db8::5 prefixlen 48") << none << QList<IpAddress>() << static6
                                 << QList<IpAddress>{address("2001:db8::5", 48)};
    QTest::newRow("static ipv6 cidr") << QString() << QStringLiteral("inet6 2001:db8::6/56") << none << QList<IpAddress>() << static6
                                      << QList<IpAddress>{address("2001:db8::6", 56)};
}

void SettingsTest::interfaces()
{
    QFETCH(QString, line);
    QFETCH(QString, ipv6Line);
    QFETCH(int, ipv4);
    QFETCH(QList<IpAddress>, ipv4Addresses);
    QFETCH(int, ipv6);
    QFETCH(QList<IpAddress>, ipv6Addresses);

    QMap<QString, QString> variables;
    if (!line.isEmpty()) {
        variables.insert(QStringLiteral("ifconfig_em0"), line);
    }
    if (!ipv6Line.isEmpty()) {
        variables.insert(QStringLiteral("ifconfig_em0_ipv6"), ipv6Line);
    }
    const QList<Config> configs = RcConf::interfaces(variables, {QStringLiteral("em0"), QStringLiteral("em1")});
    QCOMPARE(configs.size(), 1);
    QCOMPARE(configs.first().name, QStringLiteral("em0"));
    QCOMPARE(int(configs.first().ipv4), ipv4);
    QCOMPARE(configs.first().ipv4Addresses, ipv4Addresses);
    QCOMPARE(int(configs.first().ipv6), ipv6);
    QCOMPARE(configs.first().ipv6Addresses, ipv6Addresses);
}

void SettingsTest::defaultIfconfig()
{
    const QMap<QString, QString> variables = {{QStringLiteral("ifconfig_DEFAULT"), QStringLiteral("SYNCDHCP")},
                                              {QStringLiteral("ifconfig_em1"), QStringLiteral("inet 10.0.0.2/24")},
                                              {QStringLiteral("ifconfig_em1_alias0"), QStringLiteral("inet 10.0.1.2/24")}};
    const QList<Config> configs = RcConf::interfaces(variables, {QStringLiteral("em0"), QStringLiteral("em1")});
    QCOMPARE(configs.size(), 2);
    QCOMPARE(configs.at(0).ipv4, Config::Ipv4::Dhcp);
    QCOMPARE(configs.at(1).ipv4Addresses, (QList<IpAddress>{address("10.0.0.2", 24), address("10.0.1.2", 24)}));
}

void SettingsTest::defaultRouters()
{
    const QMap<QString, QString> variables = {{QStringLiteral("ifconfig_em0"), QStringLiteral("inet 10.0.0.2/24")},
                                              {QStringLiteral("ifconfig_em1"), QStringLiteral("inet 192.168.5.2/24")},
                                              {QStringLiteral("ifconfig_em2"), QStringLiteral("DHCP")},
                                              {QStringLiteral("defaultrouter"), QStringLiteral("192.168.5.1")},
                                              {QStringLiteral("ifconfig_em1_ipv6"), QStringLiteral("inet6 2001:db8::2/64")},
                                              {QStringLiteral("ipv6_defaultrouter"), QStringLiteral("2001:db8::1")}};
    const QList<Config> configs = RcConf::interfaces(variables, {QStringLiteral("em0"), QStringLiteral("em1"), QStringLiteral("em2")});
    QCOMPARE(configs.size(), 3);
    QVERIFY(configs.at(0).ipv4Gateway.isNull());
    QCOMPARE(configs.at(1).ipv4Gateway, QHostAddress(QStringLiteral("192.168.5.1")));
    QCOMPARE(configs.at(1).ipv6Gateway, QHostAddress(QStringLiteral("2001:db8::1")));
    QVERIFY(configs.at(2).ipv4Gateway.isNull());
}

void SettingsTest::connectionSettings()
{
    Config config;
    config.name = QStringLiteral("em0");
    config.ipv4 = Config::Ipv4::Static;
    config.ipv4Addresses = {address("10.0.0.2", 24)};
    config.ipv4Gateway = QHostAddress(QStringLiteral("10.0.0.1"));
    config.ipv6 = Config::Ipv6::Auto;

    const VariantMapMap settings = RcConf::connectionSettings(config);
    const QVariantMap connection = settings.value(QStringLiteral("connection"));
    QCOMPARE(connection.value(QStringLiteral("type")).toString(), QStringLiteral("802-3-ethernet"));
    QCOMPARE(connection.value(QStringLiteral("interface-name")).toString(), QStringLiteral("em0"));
    QCOMPARE(connection.value(QStringLiteral("uuid")).toString(), RcConf::connectionUuid(QStringLiteral("em0")));
    QVERIFY(settings.contains(QStringLiteral("802-3-ethernet")));
    const QVariantMap ipv4 = settings.value(QStringLiteral("ipv4"));
    QCOMPARE(ipv4.value(QStringLiteral("method")).toString(), QStringLiteral("manual"));
    QCOMPARE(ipv4.value(QStringLiteral("gateway")).toString(), QStringLiteral("10.0.0.1"));
    const VariantMapList addresses = ipv4.value(QStringLiteral("address-data")).value<VariantMapList>();
    QCOMPARE(addresses.size(), 1);
    QCOMPARE(addresses.first().value(QStringLiteral("address")).toString(), QStringLiteral("10.0.0.2"));
    QCOMPARE(addresses.first().value(QStringLiteral("prefix")).metaType(), QMetaType::fromType<uint>());
    QCOMPARE(settings.value(QStringLiteral("ipv6")).value(QStringLiteral("method")).toString(), QStringLiteral("auto"));

    config.ipv4 = Config::Ipv4::Dhcp;
    QCOMPARE(RcConf::connectionSettings(config).value(QStringLiteral("ipv4")).value(QStringLiteral("method")).toString(), QStringLiteral("auto"));
    config.ipv4 = Config::Ipv4::None;
    QCOMPARE(RcConf::connectionSettings(config).value(QStringLiteral("ipv4")).value(QStringLiteral("method")).toString(), QStringLiteral("disabled"));
}

void SettingsTest::stableUuids()
{
    QCOMPARE(RcConf::connectionUuid(QStringLiteral("em0")), RcConf::connectionUuid(QStringLiteral("em0")));
    QVERIFY(RcConf::connectionUuid(QStringLiteral("em0")) != RcConf::connectionUuid(QStringLiteral("em1")));
    QVERIFY(!QUuid(RcConf::connectionUuid(QStringLiteral("em0"))).isNull());
}

void SettingsTest::secretsRemoved()
{
    const VariantMapMap removed = Secrets::removed(wifiSettings(0));
    QVERIFY(!removed.value(QStringLiteral("802-11-wireless-security")).contains(QStringLiteral("psk")));
    QCOMPARE(removed.value(QStringLiteral("802-11-wireless-security")).value(QStringLiteral("key-mgmt")).toString(), QStringLiteral("wpa-psk"));
    QCOMPARE(removed.value(QStringLiteral("802-11-wireless")), wifiSettings(0).value(QStringLiteral("802-11-wireless")));

    const VariantMapMap other = Secrets::removed(vpnAndWireguardSettings());
    QVERIFY(!other.value(QStringLiteral("vpn")).contains(QStringLiteral("secrets")));
    QVERIFY(other.value(QStringLiteral("vpn")).contains(QStringLiteral("data")));
    QVERIFY(!other.value(QStringLiteral("wireguard")).contains(QStringLiteral("private-key")));
    const VariantMapList peers = other.value(QStringLiteral("wireguard")).value(QStringLiteral("peers")).value<VariantMapList>();
    QCOMPARE(peers.size(), 2);
    for (const QVariantMap &peer : peers) {
        QVERIFY(peer.contains(QStringLiteral("public-key")));
        QVERIFY(!peer.contains(QStringLiteral("preshared-key")));
    }
}

void SettingsTest::secretsOnly()
{
    const VariantMapMap wifi = Secrets::only(wifiSettings(0), QStringLiteral("802-11-wireless-security"));
    QCOMPARE(wifi.size(), 1);
    QCOMPARE(wifi.value(QStringLiteral("802-11-wireless-security")), (QVariantMap{{QStringLiteral("psk"), QStringLiteral("secret123")}}));
    QVERIFY(Secrets::only(wifiSettings(0), QStringLiteral("vpn")).isEmpty());

    const VariantMapMap all = Secrets::only(vpnAndWireguardSettings(), QString());
    QCOMPARE(all.value(QStringLiteral("wireguard")).value(QStringLiteral("private-key")).toString(), QStringLiteral("private"));
    QCOMPARE(all.value(QStringLiteral("wireguard")).value(QStringLiteral("peers")).value<VariantMapList>().size(), 2);
    QCOMPARE(all.value(QStringLiteral("vpn")).value(QStringLiteral("secrets")).value<StringMap>().size(), 2);
}

void SettingsTest::systemOwnedSecrets()
{
    QVERIFY(Secrets::systemOwned(wifiSettings(0)).value(QStringLiteral("802-11-wireless-security")).contains(QStringLiteral("psk")));
    // Agent-owned (1) and not-saved (2) secrets never stay with the daemon.
    QVERIFY(!Secrets::systemOwned(wifiSettings(1)).value(QStringLiteral("802-11-wireless-security")).contains(QStringLiteral("psk")));
    QVERIFY(!Secrets::systemOwned(wifiSettings(2)).value(QStringLiteral("802-11-wireless-security")).contains(QStringLiteral("psk")));

    const VariantMapMap kept = Secrets::systemOwned(vpnAndWireguardSettings());
    QCOMPARE(kept.value(QStringLiteral("vpn")).value(QStringLiteral("secrets")).value<StringMap>(),
             (StringMap{{QStringLiteral("cert-pass"), QStringLiteral("c")}}));
    const VariantMapList peers = kept.value(QStringLiteral("wireguard")).value(QStringLiteral("peers")).value<VariantMapList>();
    QVERIFY(peers.at(0).contains(QStringLiteral("preshared-key")));
    QVERIFY(!peers.at(1).contains(QStringLiteral("preshared-key")));
}

void SettingsTest::previousSecrets()
{
    const VariantMapMap old = wifiSettings(0);
    const VariantMapMap updated = Secrets::withPreviousSecrets(Secrets::removed(wifiSettings(0)), old);
    QCOMPARE(updated.value(QStringLiteral("802-11-wireless-security")).value(QStringLiteral("psk")).toString(), QStringLiteral("secret123"));

    // Once the update hands the secret to an agent, the old one isn't brought back.
    const VariantMapMap toAgent = Secrets::withPreviousSecrets(Secrets::removed(wifiSettings(1)), old);
    QVERIFY(!toAgent.value(QStringLiteral("802-11-wireless-security")).contains(QStringLiteral("psk")));

    // A new secret wins over the old one.
    VariantMapMap changed = wifiSettings(0);
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("psk")] = QStringLiteral("new");
    QCOMPARE(Secrets::withPreviousSecrets(changed, old).value(QStringLiteral("802-11-wireless-security")).value(QStringLiteral("psk")).toString(),
             QStringLiteral("new"));

    const VariantMapMap vpn = Secrets::withPreviousSecrets(Secrets::removed(vpnAndWireguardSettings()), vpnAndWireguardSettings());
    QCOMPARE(vpn.value(QStringLiteral("vpn")).value(QStringLiteral("secrets")).value<StringMap>(),
             (StringMap{{QStringLiteral("cert-pass"), QStringLiteral("c")}}));
    QCOMPARE(vpn.value(QStringLiteral("wireguard")).value(QStringLiteral("private-key")).toString(), QStringLiteral("private"));
    const VariantMapList peers = vpn.value(QStringLiteral("wireguard")).value(QStringLiteral("peers")).value<VariantMapList>();
    QCOMPARE(peers.at(0).value(QStringLiteral("preshared-key")).toString(), QStringLiteral("shared1"));
    QVERIFY(!peers.at(1).contains(QStringLiteral("preshared-key")));
}

void SettingsTest::storedSettingsKeepTypes()
{
    VariantMapMap settings = wifiSettings(0);
    settings[QStringLiteral("ipv4")] = {
        {QStringLiteral("address-data"),
         QVariant::fromValue(VariantMapList{{{QStringLiteral("address"), QStringLiteral("10.0.0.2")}, {QStringLiteral("prefix"), 24u}}})},
        {QStringLiteral("dns"), QVariant::fromValue(UIntList{0x08080808u})},
        {QStringLiteral("addresses"), QVariant::fromValue(QList<UIntList>{{1u, 24u, 2u}})},
        {QStringLiteral("route-metric"), qlonglong(-1)},
        {QStringLiteral("dhcp-timeout"), 45},
    };
    settings[QStringLiteral("ipv6")] = {
        {QStringLiteral("addresses"), QVariant::fromValue(QList<Ip6AddressStruct>{{QByteArray(16, '\1'), 64u, QByteArray(16, '\0')}})},
        {QStringLiteral("routes"), QVariant::fromValue(QList<Ip6RouteStruct>{{QByteArray(16, '\2'), 48u, QByteArray(16, '\3'), 10u}})},
        {QStringLiteral("dns"), QVariant::fromValue(ByteArrayList{QByteArray(16, '\4')})},
        {QStringLiteral("dns-search"), QStringList{QStringLiteral("example.org")}},
    };
    settings[QStringLiteral("802-3-ethernet")] = {{QStringLiteral("s390-options"), QVariant::fromValue(StringMap{{QStringLiteral("a"), QStringLiteral("b")}})},
                                                  {QStringLiteral("auto-negotiate"), true},
                                                  {QStringLiteral("speed"), uint(1000)},
                                                  {QStringLiteral("wake-on-lan"), uchar(1)},
                                                  {QStringLiteral("mtu"), qulonglong(9000)}};

    const std::optional<VariantMapMap> read = SettingsValue::deserialize(SettingsValue::serialize(settings));
    QVERIFY(read);
    QCOMPARE(*read, settings);
    for (auto setting = settings.cbegin(); setting != settings.cend(); ++setting) {
        for (auto it = setting->cbegin(); it != setting->cend(); ++it) {
            QCOMPARE(read->value(setting.key()).value(it.key()).metaType(), it.value().metaType());
            // A type QtDBus can't send has no signature.
            QVERIFY2(qstrlen(QDBusMetaType::typeToSignature(it.value().metaType())) > 0, it.value().metaType().name());
            QCOMPARE(QDBusMetaType::typeToSignature(read->value(setting.key()).value(it.key()).metaType()),
                     QDBusMetaType::typeToSignature(it.value().metaType()));
        }
    }
}

void SettingsTest::unreadableData()
{
    QVERIFY(!SettingsValue::deserialize(QByteArray()));
    QVERIFY(!SettingsValue::deserialize(QByteArrayLiteral("not stored settings")));
    const QByteArray stored = SettingsValue::serialize(wifiSettings(0));
    QVERIFY(!SettingsValue::deserialize(stored.left(stored.size() / 2)));
}

QTEST_GUILESS_MAIN(SettingsTest)

#include "settingstest.moc"
