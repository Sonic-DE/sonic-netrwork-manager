/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "wpa.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QRegularExpression>

#include <Sonic/Logging/Log>

#include <sys/socket.h>
#include <sys/un.h>

#include <cerrno>
#include <cstring>
#include <unistd.h>

#include <nm-dbus-interface.h>

namespace {
constexpr int RequestTimeoutMs = 10 * 1000;

bool fillAddress(sockaddr_un &address, const QString &path)
{
    const QByteArray encoded = QFile::encodeName(path);
    if (encoded.size() >= qsizetype(sizeof(address.sun_path))) {
        return false;
    }
    address = {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, encoded.constData(), encoded.size());
    return true;
}

// Events start with "<level>"; replies never do.
bool isEvent(const QByteArray &message)
{
    return message.size() >= 3 && message.at(0) == '<' && message.at(2) == '>';
}
}

WpaControl::WpaControl(const QString &serverPath, const QString &clientDirectory, bool monitor, QObject *parent)
    : QObject(parent)
    , m_serverPath(serverPath)
    , m_clientDirectory(clientDirectory)
    , m_monitor(monitor)
{
    m_timeout.setSingleShot(true);
    m_timeout.setInterval(RequestTimeoutMs);
    connect(&m_timeout, &QTimer::timeout, this, [this] {
        // Only the command and the variable's name: values can be passwords.
        sonicWarning() << "wpa_supplicant didn't answer" << (m_pending.isEmpty() ? QString() : m_pending.first().first.section(u' ', 0, 2));
        finishFront(false, QString());
    });
}

WpaControl::~WpaControl()
{
    m_notifier.reset();
    if (m_socket >= 0) {
        if (m_monitor) {
            ::send(m_socket, "DETACH", 6, 0);
        }
        ::close(m_socket);
        QFile::remove(m_clientPath);
    }
}

bool WpaControl::open(QString *error)
{
    static int counter = 0;
    m_clientPath = QDir(m_clientDirectory).filePath(QStringLiteral("wpa_ctrl_%1-%2").arg(QCoreApplication::applicationPid()).arg(++counter));
    sockaddr_un client;
    sockaddr_un server;
    if (!fillAddress(client, m_clientPath) || !fillAddress(server, m_serverPath)) {
        *error = QStringLiteral("socket path too long");
        return false;
    }
    m_socket = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (m_socket < 0) {
        *error = QString::fromLocal8Bit(strerror(errno));
        return false;
    }
    QFile::remove(m_clientPath);
    if (::bind(m_socket, reinterpret_cast<sockaddr *>(&client), sizeof(client)) != 0
        || ::connect(m_socket, reinterpret_cast<sockaddr *>(&server), sizeof(server)) != 0) {
        *error = QString::fromLocal8Bit(strerror(errno));
        ::close(m_socket);
        m_socket = -1;
        QFile::remove(m_clientPath);
        return false;
    }
    m_notifier = std::make_unique<QSocketNotifier>(m_socket, QSocketNotifier::Read);
    connect(m_notifier.get(), &QSocketNotifier::activated, this, &WpaControl::read);
    if (m_monitor) {
        request(QStringLiteral("ATTACH"), [](bool ok, const QString &reply) {
            if (!ok || !reply.startsWith(QLatin1String("OK"))) {
                sonicWarning() << "wpa_supplicant refused ATTACH:" << reply;
            }
        });
    }
    return true;
}

void WpaControl::request(const QString &command, Reply done)
{
    m_pending.append({command, std::move(done)});
    if (!m_waiting) {
        sendNext();
    }
}

void WpaControl::sendNext()
{
    if (m_pending.isEmpty() || m_socket < 0) {
        return;
    }
    const QByteArray command = m_pending.first().first.toUtf8();
    if (::send(m_socket, command.constData(), command.size(), 0) < 0) {
        sonicWarning() << "Couldn't send to wpa_supplicant:" << strerror(errno);
        finishFront(false, QString());
        return;
    }
    m_waiting = true;
    m_timeout.start();
}

void WpaControl::finishFront(bool ok, const QString &reply)
{
    m_timeout.stop();
    m_waiting = false;
    if (m_pending.isEmpty()) {
        return;
    }
    const Reply done = m_pending.takeFirst().second;
    if (done) {
        done(ok, reply);
    }
    sendNext();
}

void WpaControl::read()
{
    char buffer[16384];
    for (;;) {
        const ssize_t length = ::recv(m_socket, buffer, sizeof(buffer) - 1, 0);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            // EWOULDBLOCK is EAGAIN on Linux and FreeBSD.
            if (errno != EAGAIN) {
                sonicWarning() << "wpa_supplicant's socket failed:" << strerror(errno);
                m_notifier->setEnabled(false);
                Q_EMIT closed();
            }
            return;
        }
        const QByteArray message(buffer, length);
        if (isEvent(message)) {
            Q_EMIT eventReceived(QString::fromUtf8(message.mid(3)).trimmed());
        } else if (m_waiting) {
            finishFront(!message.startsWith("FAIL"), QString::fromUtf8(message));
        }
    }
}

QList<Wpa::ScanResult> Wpa::parseScanResults(const QString &text)
{
    // "bssid / frequency / signal level / flags / ssid", tab-separated, after a header line.
    QList<ScanResult> results;
    const QStringList lines = text.split(u'\n', Qt::SkipEmptyParts);
    for (qsizetype i = 1; i < lines.size(); ++i) {
        const QStringList fields = lines.at(i).split(u'\t');
        if (fields.size() < 4) {
            continue;
        }
        results.append({fields.at(0), fields.at(1).toUInt(), fields.at(2).toInt(), fields.at(3), decodeSsid(fields.value(4))});
    }
    return results;
}

QList<Wpa::Network> Wpa::parseNetworks(const QString &text)
{
    // "network id / ssid / bssid / flags", tab-separated, after a header line.
    QList<Network> networks;
    const QStringList lines = text.split(u'\n', Qt::SkipEmptyParts);
    for (qsizetype i = 1; i < lines.size(); ++i) {
        const QStringList fields = lines.at(i).split(u'\t');
        bool ok = false;
        const int id = fields.value(0).toInt(&ok);
        if (ok && fields.size() >= 2) {
            networks.append({id, decodeSsid(fields.at(1)), fields.value(2), fields.value(3), QString()});
        }
    }
    return networks;
}

QMap<QString, QString> Wpa::parseStatus(const QString &text)
{
    QMap<QString, QString> status;
    const QStringList lines = text.split(u'\n', Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const qsizetype equals = line.indexOf(u'=');
        if (equals > 0) {
            status.insert(line.left(equals), line.mid(equals + 1));
        }
    }
    return status;
}

QByteArray Wpa::decodeSsid(const QString &text)
{
    const QByteArray in = text.toUtf8();
    QByteArray out;
    for (qsizetype i = 0; i < in.size(); ++i) {
        if (in.at(i) != '\\' || i + 1 >= in.size()) {
            out.append(in.at(i));
            continue;
        }
        const char next = in.at(++i);
        switch (next) {
        case 'n':
            out.append('\n');
            break;
        case 'r':
            out.append('\r');
            break;
        case 't':
            out.append('\t');
            break;
        case 'e':
            out.append('\033');
            break;
        case 'x':
            if (i + 2 < in.size()) {
                bool ok = false;
                const int value = in.mid(i + 1, 2).toInt(&ok, 16);
                if (ok) {
                    out.append(char(value));
                    i += 2;
                    break;
                }
            }
            out.append(next);
            break;
        default:
            out.append(next);
            break;
        }
    }
    return out;
}

Wpa::Security Wpa::security(const QString &flags)
{
    Security security;
    security.mode = NM_802_11_MODE_INFRA;
    static const QRegularExpression token(QStringLiteral("\\[([^\\]]*)\\]"));
    for (auto match = token.globalMatch(flags); match.hasNext();) {
        const QString item = match.next().captured(1);
        if (item == QLatin1String("WEP")) {
            security.flags |= NM_802_11_AP_FLAGS_PRIVACY;
        } else if (item.startsWith(QLatin1String("WPS"))) {
            security.flags |= NM_802_11_AP_FLAGS_WPS;
        } else if (item == QLatin1String("IBSS")) {
            security.mode = NM_802_11_MODE_ADHOC;
        } else if (item == QLatin1String("MESH")) {
            security.mode = NM_802_11_MODE_MESH;
        } else if (item.startsWith(QLatin1String("WPA-")) || item.startsWith(QLatin1String("WPA2-")) || item.startsWith(QLatin1String("RSN-"))) {
            uint bits = 0;
            if (item.contains(QLatin1String("PSK"))) {
                bits |= NM_802_11_AP_SEC_KEY_MGMT_PSK;
            }
            if (item.contains(QLatin1String("SAE"))) {
                bits |= NM_802_11_AP_SEC_KEY_MGMT_SAE;
            }
            if (item.contains(QLatin1String("OWE"))) {
                bits |= NM_802_11_AP_SEC_KEY_MGMT_OWE;
            }
            if (item.contains(QLatin1String("EAP-SUITE-B-192"))) {
                bits |= NM_802_11_AP_SEC_KEY_MGMT_EAP_SUITE_B_192;
            } else if (item.contains(QLatin1String("EAP"))) {
                bits |= NM_802_11_AP_SEC_KEY_MGMT_802_1X;
            }
            const bool tkip = item.contains(QLatin1String("TKIP"));
            if (item.contains(QLatin1String("CCMP")) || item.contains(QLatin1String("GCMP"))) {
                bits |= NM_802_11_AP_SEC_PAIR_CCMP;
            }
            if (tkip) {
                bits |= NM_802_11_AP_SEC_PAIR_TKIP;
            }
            // The scan list doesn't name the group cipher; it is the weaker one offered.
            bits |= tkip ? NM_802_11_AP_SEC_GROUP_TKIP : NM_802_11_AP_SEC_GROUP_CCMP;
            if (item.startsWith(QLatin1String("WPA-"))) {
                security.wpaFlags |= bits;
            } else {
                security.rsnFlags |= bits;
            }
            security.flags |= NM_802_11_AP_FLAGS_PRIVACY;
        }
    }
    return security;
}

uchar Wpa::strength(int signal)
{
    if (signal > 0) {
        return uchar(std::clamp(signal, 0, 100));
    }
    return uchar(std::clamp(2 * (signal + 100), 0, 100));
}

namespace {
QString quoted(const QString &value, QString *error)
{
    if (value.contains(u'\n') || value.contains(u'\r')) {
        *error = QStringLiteral("Wi-Fi settings can't contain line breaks");
        return {};
    }
    return u'"' + value + u'"';
}

// NetworkManager keeps certificate paths as "file://<path>\0" byte arrays.
QString certificatePath(const QVariant &value)
{
    QByteArray path = value.toByteArray();
    if (path.startsWith("file://")) {
        path = path.mid(7);
    }
    while (path.endsWith('\0')) {
        path.chop(1);
    }
    return QString::fromLocal8Bit(path);
}

bool isHex(const QString &text)
{
    static const QRegularExpression hex(QStringLiteral("^[0-9a-fA-F]+$"));
    return hex.match(text).hasMatch();
}

std::optional<QString> addEap(const QVariantMap &eap, Wpa::Variables &variables, QString *error)
{
    static const QMap<QString, QString> methods = {
        {QStringLiteral("peap"), QStringLiteral("PEAP")},
        {QStringLiteral("ttls"), QStringLiteral("TTLS")},
        {QStringLiteral("tls"), QStringLiteral("TLS")},
        {QStringLiteral("pwd"), QStringLiteral("PWD")},
        {QStringLiteral("fast"), QStringLiteral("FAST")},
        {QStringLiteral("leap"), QStringLiteral("LEAP")},
        {QStringLiteral("md5"), QStringLiteral("MD5")},
    };
    QStringList names;
    const QStringList requested = eap.value(QStringLiteral("eap")).toStringList();
    for (const QString &method : requested) {
        if (!methods.contains(method)) {
            return QStringLiteral("The EAP method %1 isn't available on this system").arg(method);
        }
        names.append(methods.value(method));
    }
    if (names.isEmpty()) {
        return QStringLiteral("802-1x.eap: an EAP method is needed");
    }
    variables.append({QStringLiteral("eap"), names.join(u' ')});

    const QList<QPair<QString, QString>> strings = {
        {QStringLiteral("identity"), QStringLiteral("identity")},
        {QStringLiteral("anonymous-identity"), QStringLiteral("anonymous_identity")},
        {QStringLiteral("password"), QStringLiteral("password")},
        {QStringLiteral("private-key-password"), QStringLiteral("private_key_passwd")},
        {QStringLiteral("domain-suffix-match"), QStringLiteral("domain_suffix_match")},
        {QStringLiteral("pac-file"), QStringLiteral("pac_file")},
        {QStringLiteral("ca-path"), QStringLiteral("ca_path")},
    };
    for (const auto &[key, name] : strings) {
        const QString value = eap.value(key).toString();
        if (!value.isEmpty()) {
            variables.append({name, quoted(value, error)});
        }
    }
    const QList<QPair<QString, QString>> files = {
        {QStringLiteral("ca-cert"), QStringLiteral("ca_cert")},
        {QStringLiteral("client-cert"), QStringLiteral("client_cert")},
        {QStringLiteral("private-key"), QStringLiteral("private_key")},
    };
    for (const auto &[key, name] : files) {
        const QString path = certificatePath(eap.value(key));
        if (!path.isEmpty()) {
            variables.append({name, quoted(path, error)});
        }
    }

    QStringList phase1;
    if (eap.contains(QStringLiteral("phase1-peapver"))) {
        phase1.append(QStringLiteral("peapver=%1").arg(eap.value(QStringLiteral("phase1-peapver")).toString()));
    }
    if (eap.contains(QStringLiteral("phase1-fast-provisioning"))) {
        phase1.append(QStringLiteral("fast_provisioning=%1").arg(eap.value(QStringLiteral("phase1-fast-provisioning")).toString()));
    }
    if (!phase1.isEmpty()) {
        variables.append({QStringLiteral("phase1"), quoted(phase1.join(u' '), error)});
    }
    QStringList phase2;
    if (!eap.value(QStringLiteral("phase2-auth")).toString().isEmpty()) {
        phase2.append(QStringLiteral("auth=%1").arg(eap.value(QStringLiteral("phase2-auth")).toString().toUpper()));
    }
    if (!eap.value(QStringLiteral("phase2-autheap")).toString().isEmpty()) {
        phase2.append(QStringLiteral("autheap=%1").arg(eap.value(QStringLiteral("phase2-autheap")).toString().toUpper()));
    }
    if (!phase2.isEmpty()) {
        variables.append({QStringLiteral("phase2"), quoted(phase2.join(u' '), error)});
    }
    return std::nullopt;
}
}

std::optional<Wpa::Variables> Wpa::networkVariables(const VariantMapMap &settings, QString *error)
{
    const QVariantMap wireless = settings.value(QStringLiteral("802-11-wireless"));
    const QByteArray ssid = wireless.value(QStringLiteral("ssid")).toByteArray();
    if (ssid.isEmpty()) {
        *error = QStringLiteral("802-11-wireless.ssid: property is missing");
        return std::nullopt;
    }
    Variables variables = {{QStringLiteral("ssid"), QString::fromLatin1(ssid.toHex())}};

    const QString mode = wireless.value(QStringLiteral("mode"), QStringLiteral("infrastructure")).toString();
    if (mode == QLatin1String("ap")) {
        *error = QStringLiteral("Hotspots aren't available on this system yet");
        return std::nullopt;
    }
    if (mode == QLatin1String("adhoc")) {
        variables.append({QStringLiteral("mode"), QStringLiteral("1")});
        variables.append({QStringLiteral("frequency"), QStringLiteral("2412")});
    } else if (mode != QLatin1String("infrastructure")) {
        *error = QStringLiteral("Wi-Fi mode %1 isn't available on this system").arg(mode);
        return std::nullopt;
    }
    if (wireless.value(QStringLiteral("hidden")).toBool()) {
        variables.append({QStringLiteral("scan_ssid"), QStringLiteral("1")});
    }
    const QByteArray bssid = wireless.value(QStringLiteral("bssid")).toByteArray();
    if (bssid.size() == 6) {
        variables.append({QStringLiteral("bssid"), QString::fromLatin1(bssid.toHex(':'))});
    }

    const QVariantMap security = settings.value(QStringLiteral("802-11-wireless-security"));
    const QVariantMap eap = settings.value(QStringLiteral("802-1x"));
    const QString keyManagement = security.value(QStringLiteral("key-mgmt"), QStringLiteral("none")).toString();
    std::optional<QString> problem;
    QString pmf;

    if (!settings.contains(QStringLiteral("802-11-wireless-security")) || keyManagement == QLatin1String("none")) {
        variables.append({QStringLiteral("key_mgmt"), QStringLiteral("NONE")});
        // WEP, when the connection has keys.
        const int index = security.value(QStringLiteral("wep-tx-keyidx")).toInt();
        bool wep = false;
        for (int i = 0; i < 4; ++i) {
            const QString key = security.value(QStringLiteral("wep-key%1").arg(i)).toString();
            if (key.isEmpty()) {
                continue;
            }
            if (security.value(QStringLiteral("wep-key-type")).toUInt() == 2) {
                *error = QStringLiteral("WEP passphrases aren't available on this system; use the key itself");
                return std::nullopt;
            }
            const bool hexKey = (key.size() == 10 || key.size() == 26) && isHex(key);
            variables.append({QStringLiteral("wep_key%1").arg(i), hexKey ? key : quoted(key, error)});
            wep = true;
        }
        if (wep) {
            variables.append({QStringLiteral("wep_tx_keyidx"), QString::number(index)});
            const QString algorithm = security.value(QStringLiteral("auth-alg")).toString();
            if (algorithm == QLatin1String("shared")) {
                variables.append({QStringLiteral("auth_alg"), QStringLiteral("SHARED")});
            }
        }
    } else if (keyManagement == QLatin1String("ieee8021x")) {
        variables.append({QStringLiteral("key_mgmt"), QStringLiteral("IEEE8021X")});
        if (security.value(QStringLiteral("auth-alg")).toString() == QLatin1String("leap")) {
            variables.append({QStringLiteral("eap"), QStringLiteral("LEAP")});
            variables.append({QStringLiteral("identity"), quoted(security.value(QStringLiteral("leap-username")).toString(), error)});
            variables.append({QStringLiteral("password"), quoted(security.value(QStringLiteral("leap-password")).toString(), error)});
        } else {
            problem = addEap(eap, variables, error);
        }
    } else if (keyManagement == QLatin1String("wpa-psk") || keyManagement == QLatin1String("sae")) {
        const QString psk = security.value(QStringLiteral("psk")).toString();
        const bool sae = keyManagement == QLatin1String("sae");
        variables.append({QStringLiteral("key_mgmt"), sae ? QStringLiteral("SAE") : QStringLiteral("WPA-PSK")});
        if (sae) {
            variables.append({QStringLiteral("sae_password"), quoted(psk, error)});
            pmf = QStringLiteral("2");
        } else if (psk.size() == 64 && isHex(psk)) {
            variables.append({QStringLiteral("psk"), psk});
        } else if (psk.size() >= 8 && psk.size() <= 63) {
            variables.append({QStringLiteral("psk"), quoted(psk, error)});
        } else {
            *error = QStringLiteral("802-11-wireless-security.psk: a password has 8 to 63 characters");
            return std::nullopt;
        }
    } else if (keyManagement == QLatin1String("owe")) {
        variables.append({QStringLiteral("key_mgmt"), QStringLiteral("OWE")});
        pmf = QStringLiteral("2");
    } else if (keyManagement == QLatin1String("wpa-eap")) {
        variables.append({QStringLiteral("key_mgmt"), QStringLiteral("WPA-EAP")});
        problem = addEap(eap, variables, error);
    } else if (keyManagement == QLatin1String("wpa-eap-suite-b-192")) {
        variables.append({QStringLiteral("key_mgmt"), QStringLiteral("WPA-EAP-SUITE-B-192")});
        pmf = QStringLiteral("2");
        problem = addEap(eap, variables, error);
    } else {
        *error = QStringLiteral("Wi-Fi security %1 isn't available on this system").arg(keyManagement);
        return std::nullopt;
    }
    if (problem) {
        *error = *problem;
        return std::nullopt;
    }

    const QStringList protocols = security.value(QStringLiteral("proto")).toStringList();
    if (!protocols.isEmpty()) {
        QStringList names;
        for (const QString &protocol : protocols) {
            names.append(protocol.toUpper());
        }
        variables.append({QStringLiteral("proto"), names.join(u' ')});
    }
    for (const QString &cipher : {QStringLiteral("pairwise"), QStringLiteral("group")}) {
        const QStringList ciphers = security.value(cipher).toStringList();
        if (!ciphers.isEmpty()) {
            QStringList names;
            for (const QString &name : ciphers) {
                names.append(name.toUpper());
            }
            variables.append({cipher, names.join(u' ')});
        }
    }
    // pmf: 1 off, 2 optional, 3 required; wpa_supplicant's ieee80211w counts from 0.
    const int requested = security.value(QStringLiteral("pmf")).toInt();
    if (pmf.isEmpty() && requested >= 1 && requested <= 3) {
        pmf = QString::number(requested - 1);
    }
    if (!pmf.isEmpty()) {
        variables.append({QStringLiteral("ieee80211w"), pmf});
    }
    if (!error->isEmpty()) {
        return std::nullopt;
    }
    return variables;
}

QString Wpa::missingSecrets(const VariantMapMap &settings)
{
    if (!settings.contains(QStringLiteral("802-11-wireless-security"))) {
        return {};
    }
    const QString securitySetting = QStringLiteral("802-11-wireless-security");
    const QVariantMap security = settings.value(securitySetting);
    const QVariantMap eap = settings.value(QStringLiteral("802-1x"));
    const QString keyManagement = security.value(QStringLiteral("key-mgmt")).toString();

    if (keyManagement == QLatin1String("wpa-psk") || keyManagement == QLatin1String("sae")) {
        return security.value(QStringLiteral("psk")).toString().isEmpty() ? securitySetting : QString();
    }
    if (keyManagement == QLatin1String("none")) {
        const int index = security.value(QStringLiteral("wep-tx-keyidx")).toInt();
        const bool wep = security.contains(QStringLiteral("wep-key-type")) || security.contains(QStringLiteral("wep-key-flags"));
        return wep && security.value(QStringLiteral("wep-key%1").arg(index)).toString().isEmpty() ? securitySetting : QString();
    }
    if (keyManagement == QLatin1String("ieee8021x") && security.value(QStringLiteral("auth-alg")).toString() == QLatin1String("leap")) {
        return security.value(QStringLiteral("leap-password")).toString().isEmpty() ? securitySetting : QString();
    }
    if (keyManagement == QLatin1String("wpa-eap") || keyManagement == QLatin1String("wpa-eap-suite-b-192") || keyManagement == QLatin1String("ieee8021x")) {
        const QStringList methods = eap.value(QStringLiteral("eap")).toStringList();
        if (methods.contains(QStringLiteral("tls"))) {
            return eap.value(QStringLiteral("private-key-password")).toString().isEmpty()
                    && !certificatePath(eap.value(QStringLiteral("private-key"))).isEmpty()
                ? QStringLiteral("802-1x")
                : QString();
        }
        return eap.value(QStringLiteral("password")).toString().isEmpty() ? QStringLiteral("802-1x") : QString();
    }
    return {};
}
