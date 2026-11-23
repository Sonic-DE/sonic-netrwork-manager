/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "freebsdbackend.h"

#include "activation.h"
#include "rcconf.h"

#include <QDir>
#include <QFile>
#include <QMap>
#include <QProcess>
#include <QRandomGenerator>
#include <QSaveFile>

#include <Sonic/Logging/Log>

#include <sys/types.h>

#include <sys/socket.h>
#include <sys/sysctl.h>

#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <ifaddrs.h>
#include <iterator>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <netinet/in.h>
#include <unistd.h>

namespace {
// Interfaces that are never shown as wired devices, by driver name.
const QStringList UnmanagedDrivers = {
    QStringLiteral("bridge"),
    QStringLiteral("enc"),
    QStringLiteral("epair"),
    QStringLiteral("lo"),
    QStringLiteral("pflog"),
    QStringLiteral("tap"),
    QStringLiteral("tun"),
};

const QString ClientDirectory = QStringLiteral("/var/run/sonic-network");
const QString DefaultSupplicantConf = QStringLiteral("/etc/wpa_supplicant.conf");
const QString DefaultControlDirectory = QStringLiteral("/var/run/wpa_supplicant");

QString sysctlString(const QByteArray &name)
{
    size_t size = 0;
    if (sysctlbyname(name.constData(), nullptr, &size, nullptr, 0) != 0 || size == 0) {
        return {};
    }
    QByteArray value(qsizetype(size), '\0');
    if (sysctlbyname(name.constData(), value.data(), &size, nullptr, 0) != 0) {
        return {};
    }
    return QString::fromLocal8Bit(value.constData());
}

// The ctrl_interface directory a wpa_supplicant.conf names, plain or as "DIR=<dir> GROUP=<group>".
QString controlDirectory(const QString &confPath)
{
    QFile file(confPath);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    while (!file.atEnd()) {
        const QString line = QString::fromLocal8Bit(file.readLine()).trimmed();
        if (!line.startsWith(QLatin1String("ctrl_interface="))) {
            continue;
        }
        QString value = line.mid(int(sizeof("ctrl_interface=")) - 1);
        if (value.startsWith(QLatin1String("DIR="))) {
            value = value.mid(4).section(u' ', 0, 0);
        }
        return value;
    }
    return {};
}

// The driver part of an interface name: "vtnet" for vtnet0, "epair" for epair0a.
QString driverName(const QString &name)
{
    qsizetype end = 0;
    while (end < name.size() && !name.at(end).isDigit()) {
        ++end;
    }
    return name.left(end);
}

// FreeBSD's SA_SIZE(): sockaddrs in routing messages are padded to a multiple of long.
size_t sockaddrSize(const sockaddr *address)
{
    return address->sa_len == 0 ? sizeof(long) : 1 + ((address->sa_len - 1) | (sizeof(long) - 1));
}

// Whether the address bytes, from offset to the sockaddr's length, are all zero.
bool addressIsZero(const sockaddr *address, size_t offset)
{
    const auto *bytes = reinterpret_cast<const unsigned char *>(address);
    for (size_t i = offset; i < address->sa_len; ++i) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

QHostAddress hostAddress(const sockaddr *address)
{
    if (address->sa_family == AF_INET) {
        return QHostAddress(ntohl(reinterpret_cast<const sockaddr_in *>(address)->sin_addr.s_addr));
    }
    if (address->sa_family == AF_INET6) {
        in6_addr ip = reinterpret_cast<const sockaddr_in6 *>(address)->sin6_addr;
        // The kernel keeps the interface index in bytes 2-3 of link-local addresses.
        if (IN6_IS_ADDR_LINKLOCAL(&ip)) {
            ip.s6_addr[2] = 0;
            ip.s6_addr[3] = 0;
        }
        return QHostAddress(ip.s6_addr);
    }
    return QHostAddress();
}

uint prefixLength(const sockaddr *netmask, size_t offset)
{
    if (!netmask) {
        return 0;
    }
    uint prefix = 0;
    const auto *bytes = reinterpret_cast<const unsigned char *>(netmask);
    for (size_t i = offset; i < netmask->sa_len; ++i) {
        prefix += std::popcount(bytes[i]);
    }
    return prefix;
}

DefaultRoute readDefaultRoute(int family)
{
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    size_t size = 0;
    if (sysctl(mib, std::size(mib), nullptr, &size, nullptr, 0) != 0) {
        sonicWarning() << "Couldn't read the routing table:" << strerror(errno);
        return {};
    }
    QByteArray table(qsizetype(size), Qt::Uninitialized);
    if (sysctl(mib, std::size(mib), table.data(), &size, nullptr, 0) != 0) {
        sonicWarning() << "Couldn't read the routing table:" << strerror(errno);
        return {};
    }

    const size_t addressOffset = family == AF_INET ? offsetof(sockaddr_in, sin_addr) : offsetof(sockaddr_in6, sin6_addr);
    const char *end = table.constData() + size;
    for (const char *next = table.constData(); next + sizeof(rt_msghdr) <= end;) {
        const auto *message = reinterpret_cast<const rt_msghdr *>(next);
        if (message->rtm_msglen == 0) {
            break;
        }
        next += message->rtm_msglen;
        if ((message->rtm_flags & (RTF_UP | RTF_GATEWAY)) != (RTF_UP | RTF_GATEWAY)) {
            continue;
        }

        const sockaddr *addresses[RTAX_MAX] = {};
        const char *position = reinterpret_cast<const char *>(message + 1);
        for (int i = 0; i < RTAX_MAX && position < next; ++i) {
            if (message->rtm_addrs & (1 << i)) {
                addresses[i] = reinterpret_cast<const sockaddr *>(position);
                position += sockaddrSize(addresses[i]);
            }
        }

        const sockaddr *destination = addresses[RTAX_DST];
        const sockaddr *gateway = addresses[RTAX_GATEWAY];
        const sockaddr *netmask = addresses[RTAX_NETMASK];
        if (!destination || destination->sa_family != family || !addressIsZero(destination, addressOffset)) {
            continue;
        }
        if (netmask && !addressIsZero(netmask, addressOffset)) {
            continue;
        }
        if (!gateway || gateway->sa_family != family) {
            continue;
        }
        char name[IF_NAMESIZE] = {};
        if (!if_indextoname(message->rtm_index, name)) {
            continue;
        }
        return DefaultRoute{QString::fromLocal8Bit(name), hostAddress(gateway)};
    }
    return {};
}

// sysrc reads rc.conf the way rc does, including rc.conf.local and rc.conf.d.
QMap<QString, QString> readRcConf()
{
    QProcess sysrc;
    sysrc.start(QStringLiteral("/usr/sbin/sysrc"), {QStringLiteral("-a")});
    if (!sysrc.waitForFinished() || sysrc.exitStatus() != QProcess::NormalExit || sysrc.exitCode() != 0) {
        sonicWarning() << "Couldn't read rc.conf with sysrc:" << sysrc.errorString() << sysrc.readAllStandardError();
        return {};
    }
    return RcConf::parseSysrc(QString::fromLocal8Bit(sysrc.readAllStandardOutput()));
}

QList<Link> readLinks()
{
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) {
        sonicWarning() << "Couldn't read the network interfaces:" << strerror(errno);
        return {};
    }

    QList<Link> links;
    QMap<QString, QList<IpAddress>> ipv4;
    QMap<QString, QList<IpAddress>> ipv6;
    for (const ifaddrs *entry = list; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr) {
            continue;
        }
        const QString name = QString::fromLocal8Bit(entry->ifa_name);
        if (!FreeBSDBackend::isManaged(name)) {
            continue;
        }
        const int family = entry->ifa_addr->sa_family;
        if (family == AF_INET) {
            ipv4[name].append({hostAddress(entry->ifa_addr), prefixLength(entry->ifa_netmask, offsetof(sockaddr_in, sin_addr))});
            continue;
        }
        if (family == AF_INET6) {
            ipv6[name].append({hostAddress(entry->ifa_addr), prefixLength(entry->ifa_netmask, offsetof(sockaddr_in6, sin6_addr))});
            continue;
        }
        if (family != AF_LINK || !entry->ifa_data) {
            continue;
        }
        const auto *link = reinterpret_cast<const sockaddr_dl *>(entry->ifa_addr);
        if (link->sdl_type != IFT_ETHER) {
            continue;
        }
        const auto *data = static_cast<const if_data *>(entry->ifa_data);

        Link result;
        result.name = name;
        result.driver = driverName(name);
        const QByteArray hardware(LLADDR(link), link->sdl_alen);
        result.hwAddress = QString::fromLatin1(hardware.toHex(':').toUpper());
        result.mtu = data->ifi_mtu;
        result.speedMbps = uint(data->ifi_baudrate / 1000000);
        result.up = entry->ifa_flags & IFF_UP;
        // Drivers that can't tell report an unknown link state; then a running interface counts.
        result.carrier = data->ifi_link_state == LINK_STATE_UP || (data->ifi_link_state == LINK_STATE_UNKNOWN && (entry->ifa_flags & IFF_RUNNING));
        result.rxBytes = data->ifi_ibytes;
        result.txBytes = data->ifi_obytes;
        // wlan(4) interfaces stand for the Wi-Fi cards; their link is up while associated.
        result.wireless = result.driver == QLatin1String("wlan");
        links.append(result);
    }
    freeifaddrs(list);

    for (Link &link : links) {
        link.ipv4 = ipv4.value(link.name);
        link.ipv6 = ipv6.value(link.name);
    }
    return links;
}
}

FreeBSDBackend::FreeBSDBackend(QObject *parent)
    : Backend(parent)
{
    // One read for a burst of routing messages.
    m_refresh.setSingleShot(true);
    m_refresh.setInterval(0);
    connect(&m_refresh, &QTimer::timeout, this, &FreeBSDBackend::refresh);
}

FreeBSDBackend::~FreeBSDBackend()
{
    m_notifier.reset();
    if (m_socket >= 0) {
        ::close(m_socket);
    }
}

bool FreeBSDBackend::open()
{
    m_socket = socket(PF_ROUTE, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, AF_UNSPEC);
    if (m_socket < 0) {
        sonicCritical() << "Couldn't open the routing socket:" << strerror(errno);
        return false;
    }
    m_notifier = std::make_unique<QSocketNotifier>(m_socket, QSocketNotifier::Read);
    connect(m_notifier.get(), &QSocketNotifier::activated, this, &FreeBSDBackend::readRoutingSocket);
    if (!QDir().mkpath(ClientDirectory) || !QFile::setPermissions(ClientDirectory, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)) {
        sonicWarning() << "Couldn't create" << ClientDirectory << "; Wi-Fi won't be controllable";
    }
    createWlanInterfaces();
    m_links = readLinks();
    m_routes = DefaultRoutes{readDefaultRoute(AF_INET), readDefaultRoute(AF_INET6)};
    m_rcConf = readRcConf();
    watchConfiguration();
    return true;
}

QMap<QString, QString> FreeBSDBackend::rcConf() const
{
    return m_rcConf;
}

void FreeBSDBackend::createWlanInterfaces()
{
    const QStringList cards = sysctlString("net.wlan.devices").split(u' ', Qt::SkipEmptyParts);
    if (cards.isEmpty()) {
        return;
    }
    // The cards that already have one: net.wlan.<n>.%parent of each wlan<n>.
    QStringList taken;
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) == 0) {
        for (const ifaddrs *entry = list; entry; entry = entry->ifa_next) {
            const QString name = QString::fromLocal8Bit(entry->ifa_name);
            if (driverName(name) == QLatin1String("wlan") && entry->ifa_addr && entry->ifa_addr->sa_family == AF_LINK) {
                taken.append(sysctlString(QStringLiteral("net.wlan.%1.%parent").arg(name.mid(4)).toLatin1()));
            }
        }
        freeifaddrs(list);
    }
    for (const QString &card : cards) {
        if (taken.contains(card)) {
            continue;
        }
        QProcess ifconfig;
        ifconfig.start(QStringLiteral("/sbin/ifconfig"), {QStringLiteral("wlan"), QStringLiteral("create"), QStringLiteral("wlandev"), card});
        if (!ifconfig.waitForFinished() || ifconfig.exitCode() != 0) {
            sonicWarning() << "Couldn't create a wlan interface for" << card << ifconfig.readAllStandardError();
            continue;
        }
        const QString created = QString::fromLocal8Bit(ifconfig.readAllStandardOutput()).trimmed();
        sonicInfo() << "Created" << created << "for the Wi-Fi card" << card;
        // So it is there again after a restart, as the installer and networkmgr record it.
        QProcess sysrc;
        sysrc.start(QStringLiteral("/usr/sbin/sysrc"), {QStringLiteral("wlans_%1=%2").arg(card, created)});
        if (!sysrc.waitForFinished() || sysrc.exitCode() != 0) {
            sonicWarning() << "Couldn't record" << created << "in rc.conf" << sysrc.readAllStandardError();
        }
    }
}

QString FreeBSDBackend::controlClientDirectory() const
{
    return ClientDirectory;
}

void FreeBSDBackend::startSupplicant(const QString &interface, std::function<void(const QString &controlPath, const QString &error)> done)
{
    const QString conf = m_rcConf.value(QStringLiteral("wpa_supplicant_conf_file"), DefaultSupplicantConf);
    if (!QFile::exists(conf)) {
        // A configuration with nothing but the control socket; networks are added at run time.
        QFile file(conf);
        if (!file.open(QIODevice::WriteOnly) || file.write("ctrl_interface=/var/run/wpa_supplicant\n") < 0) {
            done({}, QStringLiteral("Couldn't create %1").arg(conf));
            return;
        }
        file.close();
        QFile::setPermissions(conf, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
    const QString directory = controlDirectory(conf);
    if (directory.isEmpty()) {
        done({}, QStringLiteral("%1 has no ctrl_interface line, so wpa_supplicant can't be controlled").arg(conf));
        return;
    }
    const QString socket = QDir(directory).filePath(interface);
    if (QFile::exists(socket)) {
        done(socket, {});
        return;
    }

    // Started the way rc.d/wpa_supplicant starts it, so either finds the other's pidfile.
    const QString driver = m_rcConf.value(QStringLiteral("wpa_supplicant_driver"), QStringLiteral("bsd"));
    run({{QStringLiteral("/usr/sbin/wpa_supplicant"),
          {QStringLiteral("-B"),
           QStringLiteral("-i"),
           interface,
           QStringLiteral("-c"),
           conf,
           QStringLiteral("-D"),
           driver,
           QStringLiteral("-P"),
           QStringLiteral("/var/run/wpa_supplicant/%1.pid").arg(interface)},
          {}}},
        true,
        [this, socket, done](const QString &error) {
            if (!error.isEmpty()) {
                done({}, error);
                return;
            }
            // -B returns once it has daemonized; the socket follows shortly after.
            auto *wait = new QTimer(this);
            auto tries = std::make_shared<int>(0);
            connect(wait, &QTimer::timeout, this, [wait, tries, socket, done] {
                if (QFile::exists(socket) || ++*tries > 25) {
                    wait->deleteLater();
                    if (QFile::exists(socket)) {
                        done(socket, {});
                    } else {
                        done({}, QStringLiteral("wpa_supplicant didn't create %1").arg(socket));
                    }
                }
            });
            wait->start(200);
        });
}

bool FreeBSDBackend::canHostHotspot(const QString &interface)
{
    const auto known = m_hostapCapable.constFind(interface);
    if (known != m_hostapCapable.cend()) {
        return *known;
    }
    // The driver's capabilities, e.g. "drivercaps=…<STA,IBSS,HOSTAP,…>".
    QProcess ifconfig;
    ifconfig.start(QStringLiteral("/sbin/ifconfig"), {interface, QStringLiteral("list"), QStringLiteral("caps")});
    const bool capable = ifconfig.waitForFinished() && ifconfig.exitCode() == 0 && ifconfig.readAllStandardOutput().contains("HOSTAP");
    m_hostapCapable.insert(interface, capable);
    return capable;
}

namespace {
const QString Hostapd = QStringLiteral("/usr/sbin/hostapd");
const QString Dnsmasq = QStringLiteral("/usr/local/sbin/dnsmasq");

// Shares the uplink through pf: its own anchor in the main ruleset, which the daemon loads when pf
// isn't running. A pf.conf of the user's own needs the anchor. Arguments: interface, uplink,
// subnet, state directory.
const char *const SharePf = R"sh(set -e
iface=$1; uplink=$2; subnet=$3; state=$4
sysctl -n net.inet.ip.forwarding > "$state/forwarding-$iface"
sysctl net.inet.ip.forwarding=1 >/dev/null
kldload -n pf
if ! pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; then
    printf 'nat-anchor "sonic-network/*"\nanchor "sonic-network/*"\n' | pfctl -f -
    pfctl -e >/dev/null 2>&1
    touch "$state/pf-enabled"
elif ! pfctl -s nat 2>/dev/null | grep -q 'sonic-network'; then
    echo 'pf is running with its own rules: add nat-anchor "sonic-network/*" to /etc/pf.conf to share the connection' >&2
    exit 1
fi
echo "nat on $uplink inet from $subnet to any -> ($uplink)" | pfctl -a "sonic-network/$iface" -f -
)sh";

// Shares the uplink through SonicDE's ipfw rules (sonic-firewall), in the numbers they leave free
// before their check-state, from a rules file their script loads again on every reload. NAT needs
// packets to go on through the rules after translation (one_pass=0). Arguments: interface, uplink,
// subnet, state directory, rules directory, first rule number.
const char *const ShareIpfw = R"sh(set -e
iface=$1; uplink=$2; subnet=$3; state=$4; dir=$5; base=$6
sysctl -n net.inet.ip.forwarding > "$state/forwarding-$iface"
[ -f "$state/one_pass" ] || sysctl -n net.inet.ip.fw.one_pass > "$state/one_pass"
sysctl net.inet.ip.forwarding=1 >/dev/null
kldload -n ipfw_nat
mkdir -p "$dir"
cat > "$dir/hotspot-$iface.rules" <<EOF
nat $base config if $uplink same_ports unreg_only reset
add $base nat $base ip4 from any to any in recv $uplink
add $((base + 1)) nat $base ip4 from $subnet to any out xmit $uplink
add $((base + 2)) allow ip4 from any to $subnet in recv $uplink
add $((base + 3)) allow ip from any to any via $iface
EOF
sysctl net.inet.ip.fw.one_pass=0 >/dev/null
ipfw -q "$dir/hotspot-$iface.rules"
)sh";

// Undoes ShareIpfw, if it ran for the interface. Arguments: interface, state directory, rules
// directory, first rule number.
const char *const UnshareIpfw = R"sh(iface=$1; state=$2; dir=$3; base=$4
[ -f "$dir/hotspot-$iface.rules" ] || exit 0
rm -f "$dir/hotspot-$iface.rules"
ipfw -q delete $base $((base + 1)) $((base + 2)) $((base + 3)) 2>/dev/null
ipfw -q nat $base delete 2>/dev/null
if [ -f "$state/forwarding-$iface" ]; then
    sysctl net.inet.ip.forwarding="$(cat "$state/forwarding-$iface")" >/dev/null
    rm -f "$state/forwarding-$iface"
fi
if [ -f "$state/one_pass" ] && ! ls "$dir"/*.rules >/dev/null 2>&1; then
    sysctl net.inet.ip.fw.one_pass="$(cat "$state/one_pass")" >/dev/null
    rm -f "$state/one_pass"
fi
exit 0
)sh";

// Each wlan<n> hotspot gets 20 rule numbers (and the same NAT instance number) from 1000 on.
QString ipfwBase(const QString &interface)
{
    return QString::number(1000 + interface.mid(4).toInt() * 20);
}

// Undoes SharePf: the anchor's rules, IP forwarding as it was, and pf if the daemon started it
// and no other hotspot runs. Arguments: interface, state directory.
const char *const UnsharePf = R"sh(iface=$1; state=$2
pfctl -a "sonic-network/$iface" -F all >/dev/null 2>&1
if [ -f "$state/forwarding-$iface" ]; then
    sysctl net.inet.ip.forwarding="$(cat "$state/forwarding-$iface")" >/dev/null
    rm -f "$state/forwarding-$iface"
fi
if [ -f "$state/pf-enabled" ] && ! ls "$state"/forwarding-* >/dev/null 2>&1; then
    pfctl -d >/dev/null 2>&1
    pfctl -F all >/dev/null 2>&1
    rm -f "$state/pf-enabled"
fi
exit 0
)sh";
}

void FreeBSDBackend::startHotspot(const QString &interface, const Hotspot &hotspot, std::function<void(const QString &error)> done)
{
    if (!QFile::exists(Hostapd)) {
        done(QStringLiteral("hostapd is missing from the system"));
        return;
    }
    if (!QFile::exists(Dnsmasq)) {
        done(QStringLiteral("Hotspots need dnsmasq (pkg install dnsmasq)"));
        return;
    }
    // ipfw NAT has to sit inside the firewall's rules, so only SonicDE's own ipfw rules have room for it.
    const bool ipfw = m_rcConf.value(QStringLiteral("firewall_enable")).compare(QLatin1String("YES"), Qt::CaseInsensitive) == 0;
    if (!hotspot.uplink.isEmpty() && ipfw && m_rcConf.value(QStringLiteral("firewall_script")) != QLatin1String(SONIC_FIREWALL_IPFW_SCRIPT)) {
        done(QStringLiteral("Sharing a connection through ipfw needs SonicDE's firewall rules: turn the firewall on in the Firewall settings"));
        return;
    }
    const int number = interface.mid(4).toInt();
    if (ipfw && number >= 50) {
        done(QStringLiteral("%1 has no room in the firewall's rules for a hotspot").arg(interface));
        return;
    }
    const QString card = sysctlString(QStringLiteral("net.wlan.%1.%parent").arg(interface.mid(4)).toLatin1());
    if (card.isEmpty()) {
        done(QStringLiteral("No Wi-Fi card found for %1").arg(interface));
        return;
    }

    // The hotspot's network: its own address first, clients from the tenth address on.
    const quint32 mask = hotspot.address.prefix == 0 ? 0 : ~quint32(0) << (32 - hotspot.address.prefix);
    const quint32 own = hotspot.address.address.toIPv4Address();
    const quint32 network = own & mask;
    const quint32 broadcast = network | ~mask;
    if (hotspot.address.prefix > 28) {
        done(QStringLiteral("The hotspot's network is too small for clients"));
        return;
    }
    const QString subnet = QStringLiteral("%1/%2").arg(QHostAddress(network).toString()).arg(hotspot.address.prefix);

    const bool fiveGhz = hotspot.band == QLatin1String("a");
    const uint channel = hotspot.channel ? hotspot.channel : (fiveGhz ? 36 : 6);
    QByteArray config = "interface=" + interface.toUtf8() + "\ndriver=bsd\nctrl_interface=/var/run/hostapd\n";
    config += "ssid2=" + hotspot.ssid.toHex() + "\n";
    config += QByteArray("hw_mode=") + (fiveGhz ? "a" : "g") + "\nchannel=" + QByteArray::number(channel) + "\n";
    if (hotspot.keyManagement == QLatin1String("wpa-psk")) {
        config += "wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=" + hotspot.passphrase.toUtf8() + "\n";
    } else if (hotspot.keyManagement == QLatin1String("sae")) {
        config += "wpa=2\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\nieee80211w=2\nsae_password=" + hotspot.passphrase.toUtf8() + "\n";
    }

    const QString hostapdConfig = QDir(ClientDirectory).filePath(QStringLiteral("hostapd-%1.conf").arg(interface));
    const QString ifconfig = QStringLiteral("/sbin/ifconfig");
    m_hotspotCards.insert(interface, card);
    QList<Command> commands = {
        {ifconfig, {interface, QStringLiteral("destroy")}, {}},
        {ifconfig, {interface, QStringLiteral("create"), QStringLiteral("wlandev"), card, QStringLiteral("wlanmode"), QStringLiteral("hostap")}, {}},
        {ifconfig,
         {interface, QStringLiteral("inet"), QStringLiteral("%1/%2").arg(hotspot.address.address.toString()).arg(hotspot.address.prefix), QStringLiteral("up")},
         {}},
        {Hostapd,
         {QStringLiteral("-B"), QStringLiteral("-P"), QDir(ClientDirectory).filePath(QStringLiteral("hostapd-%1.pid").arg(interface)), hostapdConfig},
         {},
         hostapdConfig,
         config},
        {Dnsmasq,
         {QStringLiteral("--conf-file=/dev/null"),
          QStringLiteral("--interface=%1").arg(interface),
          QStringLiteral("--bind-interfaces"),
          QStringLiteral("--except-interface=lo0"),
          QStringLiteral("--listen-address=%1").arg(hotspot.address.address.toString()),
          QStringLiteral("--dhcp-range=%1,%2,1h").arg(QHostAddress(network + 10).toString(), QHostAddress(broadcast - 1).toString()),
          QStringLiteral("--dhcp-option=option:router,%1").arg(hotspot.address.address.toString()),
          QStringLiteral("--pid-file=%1").arg(QDir(ClientDirectory).filePath(QStringLiteral("dnsmasq-%1.pid").arg(interface)))},
         {}},
    };
    if (!hotspot.uplink.isEmpty() && ipfw) {
        commands.append({QStringLiteral("/bin/sh"),
                         {QStringLiteral("-c"),
                          QString::fromLatin1(ShareIpfw),
                          QStringLiteral("sh"),
                          interface,
                          hotspot.uplink,
                          subnet,
                          ClientDirectory,
                          QStringLiteral(SONIC_FIREWALL_IPFW_DIR),
                          ipfwBase(interface)},
                         {}});
    } else if (!hotspot.uplink.isEmpty()) {
        commands.append({QStringLiteral("/bin/sh"),
                         {QStringLiteral("-c"), QString::fromLatin1(SharePf), QStringLiteral("sh"), interface, hotspot.uplink, subnet, ClientDirectory},
                         {}});
    }
    run(commands, true, std::move(done));
}

void FreeBSDBackend::stopHotspot(const QString &interface, std::function<void()> done)
{
    const QString ifconfig = QStringLiteral("/sbin/ifconfig");
    QList<Command> commands = {
        {QStringLiteral("/bin/pkill"), {QStringLiteral("-F"), QDir(ClientDirectory).filePath(QStringLiteral("hostapd-%1.pid").arg(interface))}, {}},
        {QStringLiteral("/bin/pkill"), {QStringLiteral("-F"), QDir(ClientDirectory).filePath(QStringLiteral("dnsmasq-%1.pid").arg(interface))}, {}},
        {QStringLiteral("/bin/sh"), {QStringLiteral("-c"), QString::fromLatin1(UnsharePf), QStringLiteral("sh"), interface, ClientDirectory}, {}},
        {QStringLiteral("/bin/sh"),
         {QStringLiteral("-c"),
          QString::fromLatin1(UnshareIpfw),
          QStringLiteral("sh"),
          interface,
          ClientDirectory,
          QStringLiteral(SONIC_FIREWALL_IPFW_DIR),
          ipfwBase(interface)},
         {}},
    };
    // Back to an ordinary Wi-Fi client under the same name.
    const QString card = m_hotspotCards.take(interface);
    if (!card.isEmpty()) {
        commands.append({ifconfig, {interface, QStringLiteral("destroy")}, {}});
        commands.append({ifconfig, {interface, QStringLiteral("create"), QStringLiteral("wlandev"), card}, {}});
    }
    run(commands, false, [done](const QString &) {
        done();
    });
}

void FreeBSDBackend::stopSupplicant(const QString &interface)
{
    run({{QStringLiteral("/bin/pkill"), {QStringLiteral("-F"), QStringLiteral("/var/run/wpa_supplicant/%1.pid").arg(interface)}, {}}}, false);
}

void FreeBSDBackend::run(QList<Command> commands, bool stopOnError, std::function<void(const QString &error)> done)
{
    if (commands.isEmpty()) {
        if (done) {
            done(QString());
        }
        return;
    }
    const Command command = commands.takeFirst();
    auto *process = new QProcess(this);
    const auto next = [this, process, command, commands, stopOnError, done](const QString &error) {
        process->deleteLater();
        if (!error.isEmpty()) {
            sonicWarning() << command.program << command.arguments << "failed:" << error;
            if (stopOnError) {
                if (done) {
                    done(QStringLiteral("%1 failed: %2").arg(command.program, error));
                }
                return;
            }
        }
        run(commands, stopOnError, done);
    };
    connect(process, &QProcess::finished, this, [process, next](int exitCode, QProcess::ExitStatus status) {
        if (status == QProcess::NormalExit && exitCode == 0) {
            next(QString());
            return;
        }
        const QString output = QString::fromLocal8Bit(process->readAllStandardError()).trimmed();
        next(output.isEmpty() ? QStringLiteral("exit code %1").arg(exitCode) : output);
    });
    // A program that doesn't start never finishes; finished() covers every other error.
    connect(process, &QProcess::errorOccurred, this, [process, next](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            next(process->errorString());
        }
    });
    if (!command.file.isEmpty()) {
        QSaveFile file(command.file);
        if (!file.open(QIODevice::WriteOnly) || file.write(command.fileContents) < 0 || !file.commit()) {
            next(QStringLiteral("couldn't write %1").arg(command.file));
            return;
        }
        QFile::setPermissions(command.file, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
    sonicDebug() << "Running" << command.program << command.arguments;
    process->start(command.program, command.arguments);
    if (!command.input.isEmpty()) {
        process->write(command.input);
    }
    process->closeWriteChannel();
}

void FreeBSDBackend::activate(const QString &interface, const Activation::Plan &plan)
{
    using Plan = Activation::Plan;
    const QString ifconfig = QStringLiteral("/sbin/ifconfig");
    // The gateway is passed as an argument, never as part of the script.
    const QString replaceDefault = QStringLiteral("/sbin/route -n change %1 default \"$1\" || /sbin/route -n add %1 default \"$1\"");
    // What was configured before goes first, in the same chain, so the two never overlap.
    QList<Command> commands = teardown(interface);
    commands.append({ifconfig, {interface, QStringLiteral("up")}, {}});

    switch (plan.ipv4) {
    case Plan::Ipv4::Dhcp:
        commands.append({QStringLiteral("/sbin/dhclient"), {QStringLiteral("-b"), interface}, {}});
        break;
    case Plan::Ipv4::Static:
        for (const IpAddress &address : plan.ipv4Addresses) {
            commands.append(
                {ifconfig,
                 {interface, QStringLiteral("inet"), QStringLiteral("%1/%2").arg(address.address.toString()).arg(address.prefix), QStringLiteral("alias")},
                 {}});
        }
        if (!plan.ipv4Gateway.isNull()) {
            commands.append({QStringLiteral("/bin/sh"),
                             {QStringLiteral("-c"), replaceDefault.arg(QStringLiteral("-inet")), QStringLiteral("sh"), plan.ipv4Gateway.toString()},
                             {}});
        }
        break;
    case Plan::Ipv4::LinkLocal: {
        // An address from 169.254.0.0/16, as IPv4 link-local configuration picks one.
        const quint32 host = QRandomGenerator::global()->bounded(1u, 254u) << 8 | QRandomGenerator::global()->bounded(0u, 256u);
        commands.append({ifconfig,
                         {interface, QStringLiteral("inet"), QStringLiteral("%1/16").arg(QHostAddress(0xa9fe0000u | host).toString()), QStringLiteral("alias")},
                         {}});
        break;
    }
    case Plan::Ipv4::Disabled:
        break;
    }

    switch (plan.ipv6) {
    case Plan::Ipv6::Auto:
        commands.append({ifconfig, {interface, QStringLiteral("inet6"), QStringLiteral("-ifdisabled"), QStringLiteral("accept_rtadv")}, {}});
        commands.append({QStringLiteral("/sbin/rtsol"), {interface}, {}});
        break;
    case Plan::Ipv6::Static:
        commands.append({ifconfig, {interface, QStringLiteral("inet6"), QStringLiteral("-ifdisabled")}, {}});
        for (const IpAddress &address : plan.ipv6Addresses) {
            commands.append({ifconfig,
                             {interface,
                              QStringLiteral("inet6"),
                              address.address.toString(),
                              QStringLiteral("prefixlen"),
                              QString::number(address.prefix),
                              QStringLiteral("alias")},
                             {}});
        }
        if (!plan.ipv6Gateway.isNull()) {
            commands.append({QStringLiteral("/bin/sh"),
                             {QStringLiteral("-c"), replaceDefault.arg(QStringLiteral("-inet6")), QStringLiteral("sh"), plan.ipv6Gateway.toString()},
                             {}});
        }
        break;
    case Plan::Ipv6::LinkLocal:
        commands.append({ifconfig, {interface, QStringLiteral("inet6"), QStringLiteral("-ifdisabled"), QStringLiteral("auto_linklocal")}, {}});
        break;
    case Plan::Ipv6::Disabled:
        commands.append({ifconfig, {interface, QStringLiteral("inet6"), QStringLiteral("ifdisabled")}, {}});
        break;
    case Plan::Ipv6::Ignore:
        break;
    }

    // DHCP hands its name servers to resolvconf itself.
    if (plan.ipv4 != Plan::Ipv4::Dhcp && (!plan.nameservers.isEmpty() || !plan.searches.isEmpty())) {
        QByteArray resolvConf;
        if (!plan.searches.isEmpty()) {
            resolvConf += "search " + plan.searches.join(u' ').toUtf8() + '\n';
        }
        for (const QHostAddress &server : plan.nameservers) {
            resolvConf += "nameserver " + server.toString().toUtf8() + '\n';
        }
        commands.append({QStringLiteral("/sbin/resolvconf"), {QStringLiteral("-a"), interface}, resolvConf});
    }
    run(commands, false);
}

void FreeBSDBackend::deactivate(const QString &interface)
{
    run(teardown(interface), false);
}

QList<FreeBSDBackend::Command> FreeBSDBackend::teardown(const QString &interface) const
{
    const QString ifconfig = QStringLiteral("/sbin/ifconfig");
    QList<Command> commands = {
        {QStringLiteral("/bin/pkill"), {QStringLiteral("-F"), QStringLiteral("/var/run/dhclient/dhclient.%1.pid").arg(interface)}, {}},
        {ifconfig, {interface, QStringLiteral("inet6"), QStringLiteral("-accept_rtadv")}, {}},
    };
    for (const Link &link : std::as_const(m_links)) {
        if (link.name != interface) {
            continue;
        }
        for (const IpAddress &address : link.ipv4) {
            commands.append({ifconfig, {interface, QStringLiteral("inet"), address.address.toString(), QStringLiteral("-alias")}, {}});
        }
        for (const IpAddress &address : link.ipv6) {
            if (!address.address.isLinkLocal()) {
                commands.append({ifconfig, {interface, QStringLiteral("inet6"), address.address.toString(), QStringLiteral("-alias")}, {}});
            }
        }
    }
    if (m_routes.ipv4.interface == interface) {
        commands.append(
            {QStringLiteral("/sbin/route"), {QStringLiteral("-n"), QStringLiteral("delete"), QStringLiteral("-inet"), QStringLiteral("default")}, {}});
    }
    if (m_routes.ipv6.interface == interface) {
        commands.append(
            {QStringLiteral("/sbin/route"), {QStringLiteral("-n"), QStringLiteral("delete"), QStringLiteral("-inet6"), QStringLiteral("default")}, {}});
    }
    commands.append({QStringLiteral("/sbin/resolvconf"), {QStringLiteral("-d"), interface}, {}});
    return commands;
}

void FreeBSDBackend::setInterfaceUp(const QString &interface, bool up)
{
    run({{QStringLiteral("/sbin/ifconfig"), {interface, up ? QStringLiteral("up") : QStringLiteral("down")}, {}}}, false);
}

void FreeBSDBackend::changeRcConf(const QMap<QString, QString> &set, const QStringList &remove, std::function<void(const QString &error)> done)
{
    QList<Command> commands;
    if (!set.isEmpty()) {
        QStringList assignments;
        for (auto it = set.cbegin(); it != set.cend(); ++it) {
            assignments.append(it.key() + u'=' + it.value());
        }
        commands.append({QStringLiteral("/usr/sbin/sysrc"), assignments, {}});
    }
    if (!remove.isEmpty()) {
        commands.append({QStringLiteral("/usr/sbin/sysrc"), QStringList{QStringLiteral("-x")} + remove, {}});
    }
    run(commands, true, [this, done](const QString &error) {
        reloadRcConf();
        done(error);
    });
}

void FreeBSDBackend::poll()
{
    refresh();
}

QString FreeBSDBackend::supplicantConf() const
{
    return m_rcConf.value(QStringLiteral("wpa_supplicant_conf_file"), DefaultSupplicantConf);
}

void FreeBSDBackend::watchConfiguration()
{
    m_rcConfChanged.setSingleShot(true);
    m_rcConfChanged.setInterval(500);
    connect(&m_rcConfChanged, &QTimer::timeout, this, &FreeBSDBackend::reloadRcConf);
    m_supplicantConfChanged.setSingleShot(true);
    m_supplicantConfChanged.setInterval(500);
    connect(&m_supplicantConfChanged, &QTimer::timeout, this, &FreeBSDBackend::supplicantConfigChanged);

    const QStringList files = {QStringLiteral("/etc/rc.conf"), QStringLiteral("/etc/rc.conf.local"), supplicantConf()};
    for (const QString &file : files) {
        if (QFile::exists(file)) {
            m_watcher.addPath(file);
        }
    }
    // The directories too: a file replaced by rename stops being watched, and a new one appears.
    m_watcher.addPath(QStringLiteral("/etc"));
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this](const QString &path) {
        if (!m_watcher.files().contains(path) && QFile::exists(path)) {
            m_watcher.addPath(path);
        }
        (path == supplicantConf() ? m_supplicantConfChanged : m_rcConfChanged).start();
    });
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, [this, files] {
        for (const QString &file : files) {
            if (!m_watcher.files().contains(file) && QFile::exists(file)) {
                m_watcher.addPath(file);
                (file == supplicantConf() ? m_supplicantConfChanged : m_rcConfChanged).start();
            }
        }
    });
}

void FreeBSDBackend::reloadRcConf()
{
    QMap<QString, QString> rcConf = readRcConf();
    if (rcConf != m_rcConf) {
        m_rcConf = std::move(rcConf);
        Q_EMIT changed();
    }
}

QList<Link> FreeBSDBackend::links() const
{
    return m_links;
}

DefaultRoutes FreeBSDBackend::defaultRoutes() const
{
    return m_routes;
}

bool FreeBSDBackend::isStateChange(const char *message, size_t length)
{
    // Every routing message starts with its length, version and type.
    if (length < sizeof(rt_msghdr::rtm_msglen) + 2) {
        return false;
    }
    const auto *header = reinterpret_cast<const rt_msghdr *>(message);
    if (header->rtm_version != RTM_VERSION) {
        return false;
    }
    switch (header->rtm_type) {
    case RTM_ADD:
    case RTM_DELETE:
    case RTM_CHANGE:
    case RTM_IFINFO:
    case RTM_NEWADDR:
    case RTM_DELADDR:
    case RTM_IFANNOUNCE:
        return true;
    default:
        return false;
    }
}

bool FreeBSDBackend::isManaged(const QString &name)
{
    return !UnmanagedDrivers.contains(driverName(name));
}

void FreeBSDBackend::readRoutingSocket()
{
    alignas(rt_msghdr) char buffer[8192];
    bool changed = false;
    for (;;) {
        const ssize_t length = recv(m_socket, buffer, sizeof(buffer), 0);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            // ENOBUFS: the kernel dropped messages, so the state has to be read again anyway.
            changed = changed || errno == ENOBUFS;
            break;
        }
        changed = changed || isStateChange(buffer, size_t(length));
    }
    if (changed) {
        m_refresh.start();
    }
}

void FreeBSDBackend::refresh()
{
    QList<Link> links = readLinks();
    DefaultRoutes routes{readDefaultRoute(AF_INET), readDefaultRoute(AF_INET6)};
    if (links == m_links && routes == m_routes) {
        return;
    }
    m_links = std::move(links);
    m_routes = routes;
    Q_EMIT changed();
}
