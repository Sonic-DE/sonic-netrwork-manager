/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "secrets.h"

namespace {
struct SecretKey {
    QLatin1StringView setting;
    QLatin1StringView key;
    QLatin1StringView flags;
};

// The secret properties of NetworkManager's settings (NM_SETTING_PARAM_SECRET) and their flags.
const SecretKey Keys[] = {
    {QLatin1StringView("adsl"), QLatin1StringView("password"), QLatin1StringView("password-flags")},
    {QLatin1StringView("cdma"), QLatin1StringView("password"), QLatin1StringView("password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("ca-cert-password"), QLatin1StringView("ca-cert-password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("client-cert-password"), QLatin1StringView("client-cert-password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("password"), QLatin1StringView("password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("password-raw"), QLatin1StringView("password-raw-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("phase2-ca-cert-password"), QLatin1StringView("phase2-ca-cert-password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("phase2-client-cert-password"), QLatin1StringView("phase2-client-cert-password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("phase2-private-key-password"), QLatin1StringView("phase2-private-key-password-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("pin"), QLatin1StringView("pin-flags")},
    {QLatin1StringView("802-1x"), QLatin1StringView("private-key-password"), QLatin1StringView("private-key-password-flags")},
    {QLatin1StringView("gsm"), QLatin1StringView("initial-eps-bearer-password"), QLatin1StringView("initial-eps-bearer-password-flags")},
    {QLatin1StringView("gsm"), QLatin1StringView("password"), QLatin1StringView("password-flags")},
    {QLatin1StringView("gsm"), QLatin1StringView("pin"), QLatin1StringView("pin-flags")},
    {QLatin1StringView("macsec"), QLatin1StringView("mka-cak"), QLatin1StringView("mka-cak-flags")},
    {QLatin1StringView("pppoe"), QLatin1StringView("password"), QLatin1StringView("password-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("leap-password"), QLatin1StringView("leap-password-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("psk"), QLatin1StringView("psk-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("wep-key0"), QLatin1StringView("wep-key-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("wep-key1"), QLatin1StringView("wep-key-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("wep-key2"), QLatin1StringView("wep-key-flags")},
    {QLatin1StringView("802-11-wireless-security"), QLatin1StringView("wep-key3"), QLatin1StringView("wep-key-flags")},
    {QLatin1StringView("wireguard"), QLatin1StringView("private-key"), QLatin1StringView("private-key-flags")},
};

// WireGuard peers keep a secret each; VPN secrets are a map, with their flags in the data map.
const QString Wireguard = QStringLiteral("wireguard");
const QString Peers = QStringLiteral("peers");
const QString PublicKey = QStringLiteral("public-key");
const QString PresharedKey = QStringLiteral("preshared-key");
const QString PresharedKeyFlags = QStringLiteral("preshared-key-flags");
const QString Vpn = QStringLiteral("vpn");
const QString VpnSecrets = QStringLiteral("secrets");
const QString VpnData = QStringLiteral("data");

uint vpnFlags(const QVariantMap &vpn, const QString &secret)
{
    return vpn.value(VpnData).value<StringMap>().value(secret + QLatin1String("-flags")).toUInt();
}

// Applies change to each WireGuard peer of the settings.
template<typename Change>
void changePeers(VariantMapMap &settings, Change change)
{
    if (!settings.contains(Wireguard) || !settings[Wireguard].contains(Peers)) {
        return;
    }
    VariantMapList peers = settings[Wireguard].value(Peers).value<VariantMapList>();
    for (QVariantMap &peer : peers) {
        change(peer);
    }
    settings[Wireguard].insert(Peers, QVariant::fromValue(peers));
}
}

VariantMapMap Secrets::removed(const VariantMapMap &settings)
{
    VariantMapMap result = settings;
    for (const SecretKey &secret : Keys) {
        if (result.contains(secret.setting)) {
            result[secret.setting].remove(secret.key);
        }
    }
    changePeers(result, [](QVariantMap &peer) {
        peer.remove(PresharedKey);
    });
    if (result.contains(Vpn)) {
        result[Vpn].remove(VpnSecrets);
    }
    return result;
}

VariantMapMap Secrets::only(const VariantMapMap &settings, const QString &setting)
{
    VariantMapMap result;
    const auto wanted = [&setting](const QString &name) {
        return setting.isEmpty() || setting == name;
    };
    for (const SecretKey &secret : Keys) {
        if (wanted(secret.setting) && settings.value(secret.setting).contains(secret.key)) {
            result[secret.setting].insert(secret.key, settings.value(secret.setting).value(secret.key));
        }
    }
    if (wanted(Wireguard) && settings.value(Wireguard).contains(Peers)) {
        VariantMapList peers;
        const VariantMapList all = settings.value(Wireguard).value(Peers).value<VariantMapList>();
        for (const QVariantMap &peer : all) {
            if (peer.contains(PresharedKey)) {
                peers.append({{PublicKey, peer.value(PublicKey)}, {PresharedKey, peer.value(PresharedKey)}});
            }
        }
        if (!peers.isEmpty()) {
            result[Wireguard].insert(Peers, QVariant::fromValue(peers));
        }
    }
    if (wanted(Vpn) && settings.value(Vpn).contains(VpnSecrets)) {
        result[Vpn].insert(VpnSecrets, settings.value(Vpn).value(VpnSecrets));
    }
    return result;
}

VariantMapMap Secrets::systemOwned(const VariantMapMap &settings)
{
    VariantMapMap result = settings;
    for (const SecretKey &secret : Keys) {
        if (result.contains(secret.setting) && result[secret.setting].value(secret.flags).toUInt() != 0) {
            result[secret.setting].remove(secret.key);
        }
    }
    changePeers(result, [](QVariantMap &peer) {
        if (peer.value(PresharedKeyFlags).toUInt() != 0) {
            peer.remove(PresharedKey);
        }
    });
    if (result.contains(Vpn) && result[Vpn].contains(VpnSecrets)) {
        StringMap secrets = result[Vpn].value(VpnSecrets).value<StringMap>();
        for (auto it = secrets.begin(); it != secrets.end();) {
            it = vpnFlags(result[Vpn], it.key()) != 0 ? secrets.erase(it) : std::next(it);
        }
        result[Vpn].insert(VpnSecrets, QVariant::fromValue(secrets));
    }
    return result;
}

VariantMapMap Secrets::agentOwned(const VariantMapMap &settings)
{
    VariantMapMap result;
    for (const SecretKey &secret : Keys) {
        const QVariantMap setting = settings.value(secret.setting);
        if (setting.contains(secret.key) && setting.value(secret.flags).toUInt() & 0x1) {
            result[secret.setting].insert(secret.key, setting.value(secret.key));
        }
    }
    VariantMapList peers;
    const VariantMapList all = settings.value(Wireguard).value(Peers).value<VariantMapList>();
    for (const QVariantMap &peer : all) {
        if (peer.contains(PresharedKey) && peer.value(PresharedKeyFlags).toUInt() & 0x1) {
            peers.append({{PublicKey, peer.value(PublicKey)}, {PresharedKey, peer.value(PresharedKey)}});
        }
    }
    if (!peers.isEmpty()) {
        result[Wireguard].insert(Peers, QVariant::fromValue(peers));
    }
    const QVariantMap vpn = settings.value(Vpn);
    StringMap vpnSecrets;
    const StringMap allVpn = vpn.value(VpnSecrets).value<StringMap>();
    for (auto it = allVpn.cbegin(); it != allVpn.cend(); ++it) {
        if (vpnFlags(vpn, it.key()) & 0x1) {
            vpnSecrets.insert(it.key(), it.value());
        }
    }
    if (!vpnSecrets.isEmpty()) {
        result[Vpn].insert(VpnSecrets, QVariant::fromValue(vpnSecrets));
    }
    return result;
}

bool Secrets::hasAgentOwned(const VariantMapMap &settings, const QString &setting)
{
    const auto wanted = [&setting](const QString &name) {
        return setting.isEmpty() || setting == name;
    };
    for (const SecretKey &secret : Keys) {
        if (wanted(secret.setting) && settings.contains(secret.setting) && settings.value(secret.setting).value(secret.flags).toUInt() & 0x1) {
            return true;
        }
    }
    if (wanted(Wireguard)) {
        const VariantMapList peers = settings.value(Wireguard).value(Peers).value<VariantMapList>();
        if (std::any_of(peers.cbegin(), peers.cend(), [](const QVariantMap &peer) {
                return peer.value(PresharedKeyFlags).toUInt() & 0x1;
            })) {
            return true;
        }
    }
    if (wanted(Vpn) && settings.contains(Vpn)) {
        const StringMap data = settings.value(Vpn).value(VpnData).value<StringMap>();
        for (auto it = data.cbegin(); it != data.cend(); ++it) {
            if (it.key().endsWith(QLatin1String("-flags")) && it.value().toUInt() & 0x1) {
                return true;
            }
        }
    }
    return false;
}

VariantMapMap Secrets::merged(const VariantMapMap &settings, const VariantMapMap &secrets)
{
    VariantMapMap result = settings;
    for (auto setting = secrets.cbegin(); setting != secrets.cend(); ++setting) {
        for (auto it = setting->cbegin(); it != setting->cend(); ++it) {
            if (setting.key() == Wireguard && it.key() == Peers) {
                // Peers are matched by public key; only their secrets come in.
                VariantMapList peers = result[Wireguard].value(Peers).value<VariantMapList>();
                const VariantMapList incoming = it.value().value<VariantMapList>();
                for (QVariantMap &peer : peers) {
                    for (const QVariantMap &secret : incoming) {
                        if (secret.value(PublicKey) == peer.value(PublicKey) && secret.contains(PresharedKey)) {
                            peer.insert(PresharedKey, secret.value(PresharedKey));
                        }
                    }
                }
                result[Wireguard].insert(Peers, QVariant::fromValue(peers));
            } else if (setting.key() == Vpn && it.key() == VpnSecrets) {
                StringMap all = result[Vpn].value(VpnSecrets).value<StringMap>();
                all.insert(it.value().value<StringMap>());
                result[Vpn].insert(VpnSecrets, QVariant::fromValue(all));
            } else {
                result[setting.key()].insert(it.key(), it.value());
            }
        }
    }
    return result;
}

VariantMapMap Secrets::withPreviousSecrets(const VariantMapMap &updated, const VariantMapMap &previous)
{
    VariantMapMap result = updated;
    for (const SecretKey &secret : Keys) {
        if (!result.contains(secret.setting) || result[secret.setting].contains(secret.key) || result[secret.setting].value(secret.flags).toUInt() != 0
            || !previous.value(secret.setting).contains(secret.key)) {
            continue;
        }
        result[secret.setting].insert(secret.key, previous.value(secret.setting).value(secret.key));
    }

    const VariantMapList previousPeers = previous.value(Wireguard).value(Peers).value<VariantMapList>();
    changePeers(result, [&previousPeers](QVariantMap &peer) {
        if (peer.contains(PresharedKey) || peer.value(PresharedKeyFlags).toUInt() != 0) {
            return;
        }
        for (const QVariantMap &old : previousPeers) {
            if (old.value(PublicKey) == peer.value(PublicKey) && old.contains(PresharedKey)) {
                peer.insert(PresharedKey, old.value(PresharedKey));
            }
        }
    });

    if (result.contains(Vpn) && previous.value(Vpn).contains(VpnSecrets)) {
        StringMap secrets = result[Vpn].value(VpnSecrets).value<StringMap>();
        const StringMap old = previous.value(Vpn).value(VpnSecrets).value<StringMap>();
        for (auto it = old.cbegin(); it != old.cend(); ++it) {
            if (!secrets.contains(it.key()) && vpnFlags(result[Vpn], it.key()) == 0) {
                secrets.insert(it.key(), it.value());
            }
        }
        if (!secrets.isEmpty()) {
            result[Vpn].insert(VpnSecrets, QVariant::fromValue(secrets));
        }
    }
    return result;
}
