/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "dbustypes.h"

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QSocketNotifier>
#include <QTimer>

#include <functional>
#include <memory>
#include <optional>

/*!
 * A client of wpa_supplicant's control interface: a datagram socket bound in a private directory
 * and connected to wpa_supplicant's socket. Requests are answered in order; a monitor connection
 * (after ATTACH) also receives events, which start with a "<level>" prefix.
 */
class WpaControl : public QObject {
    Q_OBJECT

public:
    using Reply = std::function<void(bool ok, const QString &reply)>;

    WpaControl(const QString &serverPath, const QString &clientDirectory, bool monitor, QObject *parent = nullptr);
    ~WpaControl() override;

    bool open(QString *error);
    void request(const QString &command, Reply done = {});

Q_SIGNALS:
    void eventReceived(const QString &text);
    // wpa_supplicant went away.
    void closed();

private:
    void read();
    void sendNext();
    void finishFront(bool ok, const QString &reply);

    QString m_serverPath;
    QString m_clientDirectory;
    QString m_clientPath;
    bool m_monitor;
    int m_socket = -1;
    std::unique_ptr<QSocketNotifier> m_notifier;
    QTimer m_timeout;
    QList<QPair<QString, Reply>> m_pending;
    bool m_waiting = false;
};

/*!
 * wpa_supplicant's text replies, and the network variables for NetworkManager's Wi-Fi settings.
 */
namespace Wpa {
struct ScanResult {
    QString bssid;
    uint frequency = 0;
    int signal = 0;
    QString flags;
    QByteArray ssid;
};

struct Security {
    uint flags = 0;
    uint wpaFlags = 0;
    uint rsnFlags = 0;
    uint mode = 0;
};

struct Network {
    int id = -1;
    QByteArray ssid;
    QString bssid;
    QString flags;
    // wpa_supplicant's key_mgmt, read separately with GET_NETWORK.
    QString keyManagement;
};

QList<ScanResult> parseScanResults(const QString &text);
QList<Network> parseNetworks(const QString &text);
QMap<QString, QString> parseStatus(const QString &text);
// SSIDs come escaped as printf_encode() writes them.
QByteArray decodeSsid(const QString &text);
// NetworkManager's access point flags for the flags column of SCAN_RESULTS.
Security security(const QString &flags);
// 0-100 from a signal level in dBm, or a level that is already a percentage.
uchar strength(int signal);

using Variables = QList<QPair<QString, QString>>;
// The network variables for a Wi-Fi connection whose settings include its secrets.
std::optional<Variables> networkVariables(const VariantMapMap &settings, QString *error);
// The setting whose secrets the connection still lacks, or nothing.
QString missingSecrets(const VariantMapMap &settings);
}
