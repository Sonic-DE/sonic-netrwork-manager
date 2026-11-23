/*
    SPDX-FileCopyrightText: 2013-2015 Red Hat, Inc.
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

// nm_conn_wireguard_import(), following NetworkManager 1.52's
// src/libnm-client-impl/nm-conn-utils.c line by line, but building the
// profile in its D-Bus form instead of through libnm-core's setting objects.

#include "sonic-libnm-private.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>

#define WIREGUARD_KEY_LEN 32

static gboolean ifname_valid_kernel(const char *name)
{
    if (!name || !name[0]) {
        return FALSE;
    }
    if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
        return FALSE;
    }
    for (int i = 0; i < IFNAMSIZ; i++) {
        const char ch = name[i];
        if (ch == '\0') {
            return TRUE;
        }
        if (ch == '/' || ch == ':' || ch == '%' || g_ascii_isspace(ch)) {
            return FALSE;
        }
    }
    return FALSE;
}

// Strict base64 of exactly @len bytes, like nm_utils_base64secret_decode().
static gboolean base64_secret_valid(const char *value, gsize len)
{
    for (const char *p = value; *p; p++) {
        if (!g_ascii_isalnum(*p) && *p != '+' && *p != '/' && *p != '=') {
            return FALSE;
        }
    }
    gsize decodedLen = 0;
    guchar *decoded = g_base64_decode(value, &decodedLen);
    gboolean valid = decodedLen == len;
    if (valid) {
        g_autofree char *encoded = g_base64_encode(decoded, decodedLen);
        valid = strcmp(encoded, value) == 0;
    }
    if (decoded) {
        memset(decoded, 0, decodedLen);
        g_free(decoded);
    }
    return valid;
}

static gboolean parse_int(const char *value, int base, gint64 min, gint64 max, gint64 *out)
{
    if (!value || !value[0]) {
        return FALSE;
    }
    char *end = NULL;
    errno = 0;
    const gint64 v = g_ascii_strtoll(value, &end, base);
    if (errno != 0 || *end != '\0' || v < min || v > max) {
        return FALSE;
    }
    *out = v;
    return TRUE;
}

// "addr" or "addr/prefix"; *out_prefix is -1 without a prefix.
static gboolean parse_inet_with_prefix(const char *value, int *out_family, char *out_addr, gsize out_addr_len, int *out_prefix)
{
    g_autofree char *addr = g_strdup(value);
    int prefix = -1;

    char *slash = strchr(addr, '/');
    if (slash) {
        *slash = '\0';
        gint64 p;
        if (!parse_int(slash + 1, 10, 0, 128, &p)) {
            return FALSE;
        }
        prefix = (int)p;
    }

    unsigned char bin[16];
    int family;
    if (inet_pton(AF_INET, addr, bin) == 1) {
        family = AF_INET;
    } else if (inet_pton(AF_INET6, addr, bin) == 1) {
        family = AF_INET6;
    } else {
        return FALSE;
    }
    if (family == AF_INET && prefix > 32) {
        return FALSE;
    }

    inet_ntop(family, bin, out_addr, out_addr_len);
    *out_family = family;
    *out_prefix = prefix;
    return TRUE;
}

// Like nm_sock_addr_endpoint_new() / _parse_endpoint(): "host:port" or "[v6]:port".
static gboolean endpoint_valid(const char *value)
{
    g_autofree char *str = g_strstrip(g_strdup(value));
    const char *port;

    if (!str[0]) {
        return FALSE;
    }
    if (str[0] == '[') {
        char *s = strchr(str + 1, ']');
        if (!s || s == str + 1 || s[1] != ':' || !s[2]) {
            return FALSE;
        }
        port = &s[2];
    } else {
        char *s = strrchr(str, ':');
        if (!s || s == str || !s[1]) {
            return FALSE;
        }
        port = &s[1];
    }
    for (const char *p = port; *p; p++) {
        if (!g_ascii_isdigit(*p)) {
            return FALSE;
        }
    }
    gint64 p;
    return parse_int(port, 10, 1, G_MAXUINT16, &p);
}

typedef struct {
    char *public_key;
    char *endpoint;
    GPtrArray *allowed_ips;
    guint32 persistent_keepalive;
    char *preshared_key;
    gboolean has_preshared_key;
} Peer;

static void peer_free(Peer *peer)
{
    if (!peer) {
        return;
    }
    g_free(peer->public_key);
    g_free(peer->endpoint);
    if (peer->allowed_ips) {
        g_ptr_array_unref(peer->allowed_ips);
    }
    if (peer->preshared_key) {
        memset(peer->preshared_key, 0, strlen(peer->preshared_key));
        g_free(peer->preshared_key);
    }
    g_free(peer);
}

static gboolean complete_peer(GPtrArray *peers, Peer *peer, gsize start_line, const char *filename, GError **error)
{
    if (!peer) {
        return TRUE;
    }
    const char *problem = NULL;
    if (!peer->public_key) {
        problem = _("missing public-key for peer");
    }
    if (problem) {
        g_set_error(error, SONIC_NM_UTILS_ERROR, 0, _("Invalid peer starting at %s:%zu: %s"), filename, start_line, problem);
        peer_free(peer);
        return FALSE;
    }
    g_ptr_array_add(peers, peer);
    return TRUE;
}

// Matches "Key=value" case-insensitively, like wg-quick.
static gboolean line_match(char *line, const char *key, const char **out_key, char **out_value)
{
    const gsize len = strlen(key);
    if (g_ascii_strncasecmp(line, key, len) != 0 || line[len] != '=') {
        return FALSE;
    }
    *out_key = key;
    *out_value = &line[len + 1];
    return TRUE;
}

static gboolean split_word(char **remainder, char **out_word)
{
    if ((*remainder)[0] == '\0') {
        return FALSE;
    }
    *out_word = *remainder;
    char *comma = strchr(*remainder, ',');
    if (comma) {
        *comma = '\0';
        *remainder = comma + 1;
    } else {
        *remainder = *remainder + strlen(*remainder);
    }
    return TRUE;
}

static GVariant *address_data(GPtrArray *addresses)
{
    GVariantBuilder builder;
    g_variant_builder_init(&builder, G_VARIANT_TYPE("aa{sv}"));
    for (guint i = 0; i < addresses->len; i += 2) {
        GVariantBuilder entry;
        g_variant_builder_init(&entry, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&entry, "{sv}", "address", g_variant_new_string(addresses->pdata[i]));
        g_variant_builder_add(&entry, "{sv}", "prefix", g_variant_new_uint32(GPOINTER_TO_UINT(addresses->pdata[i + 1])));
        g_variant_builder_add_value(&builder, g_variant_builder_end(&entry));
    }
    return g_variant_builder_end(&builder);
}

static GVariant *string_array(GPtrArray *strings)
{
    return g_variant_new_strv((const char *const *)strings->pdata, strings->len);
}

NMConnection *nm_conn_wireguard_import(const char *filename, GError **error)
{
    g_return_val_if_fail(filename, NULL);
    g_return_val_if_fail(!error || !*error, NULL);

    // Never "/etc/wireguard/$INTERFACE.conf": the file name must be <interface>.conf.
    char ifname[IFNAMSIZ];
    gboolean ifname_ok = FALSE;
    const char *base = strrchr(filename, '/');
    base = base ? base + 1 : filename;
    if (g_str_has_suffix(base, ".conf")) {
        const gsize len = strlen(base) - strlen(".conf");
        if (len > 0 && len < sizeof(ifname)) {
            memcpy(ifname, base, len);
            ifname[len] = '\0';
            ifname_ok = ifname_valid_kernel(ifname);
        }
    }
    if (!ifname_ok) {
        g_set_error_literal(error, SONIC_NM_UTILS_ERROR, 0, _("The name of the WireGuard config must be a valid interface name followed by \".conf\""));
        return NULL;
    }

    g_autofree char *content = NULL;
    gsize content_len = 0;
    if (!g_file_get_contents(filename, &content, &content_len, error)) {
        return NULL;
    }
    if (content_len > 10 * 1024 * 1024) {
        g_set_error(error, G_FILE_ERROR, G_FILE_ERROR_FAILED, "%s: file too large", filename);
        memset(content, 0, content_len);
        return NULL;
    }

    enum {
        CONTEXT_INIT,
        CONTEXT_INTERFACE,
        CONTEXT_PEER
    } context = CONTEXT_INIT;
    const gint64 TABLE_AUTO = -1;
    const gint64 TABLE_OFF = -2;
    gint64 table = TABLE_AUTO;
    guint32 listen_port = 0, fwmark = 0, mtu = 0;
    char *private_key = NULL;
    g_autoptr(GPtrArray) peers = g_ptr_array_new_with_free_func((GDestroyNotify)peer_free);
    g_autoptr(GPtrArray) dns_v4 = NULL, dns_v6 = NULL, dns_search = NULL;
    g_autoptr(GPtrArray) addr_v4 = NULL, addr_v6 = NULL; // address string, prefix pairs
    Peer *current = NULL;
    gsize current_start = 0;
    gsize line_nr = 0;
    gboolean ok = TRUE;

    char *remainder = content;
    while (ok && remainder[0] != '\0') {
        const char *key = NULL;
        char *value = NULL;
        gint64 i64;

        line_nr++;
        char *line = remainder;
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
            remainder = nl + 1;
        } else {
            remainder = line + strlen(line);
        }

        // Drop all whitespace and everything after '#', like wg's config_read_line().
        gsize n = 0;
        for (gsize l = 0; line[l]; l++) {
            if (g_ascii_isspace(line[l])) {
                continue;
            }
            if (line[l] == '#') {
                break;
            }
            line[n++] = line[l];
        }
        if (n == 0) {
            continue;
        }
        line[n] = '\0';

        if (g_ascii_strcasecmp(line, "[Interface]") == 0) {
            ok = complete_peer(peers, current, current_start, filename, error);
            current = NULL;
            context = CONTEXT_INTERFACE;
            continue;
        }
        if (g_ascii_strcasecmp(line, "[Peer]") == 0) {
            ok = complete_peer(peers, current, current_start, filename, error);
            current = g_new0(Peer, 1);
            current_start = line_nr;
            context = CONTEXT_PEER;
            continue;
        }

        enum {
            FAIL_NONE,
            FAIL_LINE,
            FAIL_VALUE,
            FAIL_SECRET
        } fail = FAIL_LINE;

        if (context == CONTEXT_INTERFACE) {
            if (line_match(line, "Address", &key, &value)) {
                fail = FAIL_NONE;
                char *word;
                while (fail == FAIL_NONE && split_word(&value, &word)) {
                    char addr[INET6_ADDRSTRLEN];
                    int family, prefix;
                    if (!parse_inet_with_prefix(word, &family, addr, sizeof(addr), &prefix)) {
                        fail = FAIL_VALUE;
                        break;
                    }
                    GPtrArray **list = family == AF_INET ? &addr_v4 : &addr_v6;
                    if (!*list) {
                        *list = g_ptr_array_new();
                        g_ptr_array_set_free_func(*list, NULL);
                    }
                    g_ptr_array_add(*list, g_strdup(addr));
                    g_ptr_array_add(*list, GUINT_TO_POINTER(prefix == -1 ? (family == AF_INET ? 32 : 128) : prefix));
                }
            } else if (line_match(line, "MTU", &key, &value)) {
                fail = parse_int(value, 0, 0, G_MAXUINT32, &i64) ? (mtu = (guint32)i64, FAIL_NONE) : FAIL_VALUE;
            } else if (line_match(line, "DNS", &key, &value)) {
                fail = FAIL_NONE;
                char *word;
                while (split_word(&value, &word)) {
                    unsigned char bin[16];
                    char text[INET6_ADDRSTRLEN];
                    if (inet_pton(AF_INET, word, bin) == 1) {
                        if (!dns_v4) {
                            dns_v4 = g_ptr_array_new_with_free_func(g_free);
                        }
                        g_ptr_array_add(dns_v4, g_strdup(inet_ntop(AF_INET, bin, text, sizeof(text))));
                    } else if (inet_pton(AF_INET6, word, bin) == 1) {
                        if (!dns_v6) {
                            dns_v6 = g_ptr_array_new_with_free_func(g_free);
                        }
                        g_ptr_array_add(dns_v6, g_strdup(inet_ntop(AF_INET6, bin, text, sizeof(text))));
                    } else {
                        if (!dns_search) {
                            dns_search = g_ptr_array_new_with_free_func(g_free);
                        }
                        g_ptr_array_add(dns_search, g_strdup(word));
                    }
                }
            } else if (line_match(line, "Table", &key, &value)) {
                if (strcmp(value, "auto") == 0) {
                    table = TABLE_AUTO;
                    fail = FAIL_NONE;
                } else if (strcmp(value, "off") == 0) {
                    table = TABLE_OFF;
                    fail = FAIL_NONE;
                } else {
                    // Table names from rt_tables aren't supported, hex is, as with `ip route`.
                    fail = parse_int(value, 0, 0, G_MAXINT32, &i64) ? (table = i64, FAIL_NONE) : FAIL_VALUE;
                }
            } else if (line_match(line, "PreUp", &key, &value) || line_match(line, "PreDown", &key, &value) || line_match(line, "PostUp", &key, &value)
                       || line_match(line, "PostDown", &key, &value)) {
                // NetworkManager runs no scripts and ignores these.
                fail = FAIL_NONE;
            } else if (line_match(line, "SaveConfig", &key, &value)) {
                fail = (strcmp(value, "true") == 0 || strcmp(value, "false") == 0) ? FAIL_NONE : FAIL_VALUE;
            } else if (line_match(line, "ListenPort", &key, &value)) {
                fail = parse_int(value, 10, 0, 0xFFFF, &i64) ? (listen_port = (guint32)i64, FAIL_NONE) : FAIL_VALUE;
            } else if (line_match(line, "FwMark", &key, &value)) {
                if (strcmp(value, "off") == 0) {
                    fwmark = 0;
                    fail = FAIL_NONE;
                } else {
                    fail = parse_int(value, 0, 0, G_MAXINT32, &i64) ? (fwmark = (guint32)i64, FAIL_NONE) : FAIL_VALUE;
                }
            } else if (line_match(line, "PrivateKey", &key, &value)) {
                if (base64_secret_valid(value, WIREGUARD_KEY_LEN)) {
                    private_key = value;
                    fail = FAIL_NONE;
                } else {
                    fail = FAIL_SECRET;
                }
            }
        } else if (context == CONTEXT_PEER) {
            if (line_match(line, "Endpoint", &key, &value)) {
                if (endpoint_valid(value)) {
                    g_free(current->endpoint);
                    current->endpoint = g_strdup(value);
                    fail = FAIL_NONE;
                } else {
                    fail = FAIL_VALUE;
                }
            } else if (line_match(line, "PublicKey", &key, &value)) {
                if (base64_secret_valid(value, WIREGUARD_KEY_LEN)) {
                    g_free(current->public_key);
                    current->public_key = g_strdup(value);
                    fail = FAIL_NONE;
                } else {
                    fail = FAIL_VALUE;
                }
            } else if (line_match(line, "AllowedIPs", &key, &value)) {
                fail = FAIL_NONE;
                char *word;
                while (split_word(&value, &word)) {
                    char addr[INET6_ADDRSTRLEN];
                    int family, prefix;
                    if (!parse_inet_with_prefix(word, &family, addr, sizeof(addr), &prefix)) {
                        fail = FAIL_VALUE;
                        break;
                    }
                    if (!current->allowed_ips) {
                        current->allowed_ips = g_ptr_array_new_with_free_func(g_free);
                    }
                    g_ptr_array_add(current->allowed_ips, prefix >= 0 ? g_strdup_printf("%s/%d", addr, prefix) : g_strdup(addr));
                }
            } else if (line_match(line, "PersistentKeepalive", &key, &value)) {
                if (strcmp(value, "off") == 0) {
                    current->persistent_keepalive = 0;
                    fail = FAIL_NONE;
                } else {
                    fail = parse_int(value, 10, 0, G_MAXUINT16, &i64) ? (current->persistent_keepalive = (guint32)i64, FAIL_NONE) : FAIL_VALUE;
                }
            } else if (line_match(line, "PresharedKey", &key, &value)) {
                if (base64_secret_valid(value, WIREGUARD_KEY_LEN)) {
                    g_free(current->preshared_key);
                    current->preshared_key = g_strdup(value);
                    current->has_preshared_key = TRUE;
                    fail = FAIL_NONE;
                } else {
                    fail = FAIL_SECRET;
                }
            }
        }

        switch (fail) {
        case FAIL_NONE:
            break;
        case FAIL_LINE:
            g_set_error(error, SONIC_NM_UTILS_ERROR, 0, _("unrecognized line at %s:%zu"), filename, line_nr);
            ok = FALSE;
            break;
        case FAIL_VALUE:
            g_set_error(error, SONIC_NM_UTILS_ERROR, 0, _("invalid value for '%s' at %s:%zu"), key, filename, line_nr);
            ok = FALSE;
            break;
        case FAIL_SECRET:
            g_set_error(error, SONIC_NM_UTILS_ERROR, 0, _("invalid secret '%s' at %s:%zu"), key, filename, line_nr);
            ok = FALSE;
            break;
        }
    }

    if (ok) {
        ok = complete_peer(peers, current, current_start, filename, error);
        current = NULL;
    }
    peer_free(current);

    if (!ok) {
        memset(content, 0, content_len);
        return NULL;
    }

    GVariantBuilder connection;
    g_variant_builder_init(&connection, NM_VARIANT_TYPE_CONNECTION);

    g_autofree char *uuid = g_uuid_string_random();
    GVariantBuilder s_con;
    g_variant_builder_init(&s_con, NM_VARIANT_TYPE_SETTING);
    g_variant_builder_add(&s_con, "{sv}", NM_SETTING_CONNECTION_ID, g_variant_new_string(ifname));
    g_variant_builder_add(&s_con, "{sv}", NM_SETTING_CONNECTION_UUID, g_variant_new_string(uuid));
    g_variant_builder_add(&s_con, "{sv}", NM_SETTING_CONNECTION_TYPE, g_variant_new_string(NM_SETTING_WIREGUARD_SETTING_NAME));
    g_variant_builder_add(&s_con, "{sv}", NM_SETTING_CONNECTION_INTERFACE_NAME, g_variant_new_string(ifname));
    g_variant_builder_add(&connection, "{s@a{sv}}", NM_SETTING_CONNECTION_SETTING_NAME, g_variant_builder_end(&s_con));

    GVariantBuilder s_wg;
    g_variant_builder_init(&s_wg, NM_VARIANT_TYPE_SETTING);
    if (private_key) {
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_PRIVATE_KEY, g_variant_new_string(private_key));
    }
    if (listen_port) {
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_LISTEN_PORT, g_variant_new_uint32(listen_port));
    }
    if (fwmark) {
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_FWMARK, g_variant_new_uint32(fwmark));
    }
    if (mtu) {
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_MTU, g_variant_new_uint32(mtu));
    }
    if (table == TABLE_OFF) {
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_PEER_ROUTES, g_variant_new_boolean(FALSE));
    }
    if (peers->len > 0) {
        GVariantBuilder peerList;
        g_variant_builder_init(&peerList, G_VARIANT_TYPE("aa{sv}"));
        for (guint i = 0; i < peers->len; i++) {
            const Peer *peer = peers->pdata[i];
            GVariantBuilder p;
            g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
            g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_PUBLIC_KEY, g_variant_new_string(peer->public_key));
            if (peer->endpoint) {
                g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_ENDPOINT, g_variant_new_string(peer->endpoint));
            }
            if (peer->allowed_ips) {
                g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_ALLOWED_IPS, string_array(peer->allowed_ips));
            }
            if (peer->persistent_keepalive) {
                g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_PERSISTENT_KEEPALIVE, g_variant_new_uint32(peer->persistent_keepalive));
            }
            if (peer->has_preshared_key) {
                g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_PRESHARED_KEY, g_variant_new_string(peer->preshared_key));
                g_variant_builder_add(&p, "{sv}", NM_WIREGUARD_PEER_ATTR_PRESHARED_KEY_FLAGS, g_variant_new_uint32(NM_SETTING_SECRET_FLAG_NONE));
            }
            g_variant_builder_add_value(&peerList, g_variant_builder_end(&p));
        }
        g_variant_builder_add(&s_wg, "{sv}", NM_SETTING_WIREGUARD_PEERS, g_variant_builder_end(&peerList));
    }
    g_variant_builder_add(&connection, "{s@a{sv}}", NM_SETTING_WIREGUARD_SETTING_NAME, g_variant_builder_end(&s_wg));

    for (int is_v4 = 1; is_v4 >= 0; is_v4--) {
        GPtrArray *addresses = is_v4 ? addr_v4 : addr_v6;
        GPtrArray *dns = is_v4 ? dns_v4 : dns_v6;
        GPtrArray *search = dns_search;

        // An IP setting can't be disabled and carry DNS, so DNS needs an address of that family.
        if (!addresses) {
            dns = NULL;
            search = NULL;
        }

        GVariantBuilder s_ip;
        g_variant_builder_init(&s_ip, NM_VARIANT_TYPE_SETTING);
        g_variant_builder_add(&s_ip,
                              "{sv}",
                              NM_SETTING_IP_CONFIG_METHOD,
                              g_variant_new_string(addresses ? (is_v4 ? NM_SETTING_IP4_CONFIG_METHOD_MANUAL : NM_SETTING_IP6_CONFIG_METHOD_MANUAL)
                                                             : (is_v4 ? NM_SETTING_IP4_CONFIG_METHOD_DISABLED : NM_SETTING_IP6_CONFIG_METHOD_DISABLED)));
        if (addresses) {
            g_variant_builder_add(&s_ip, "{sv}", "address-data", address_data(addresses));
        }
        if (dns) {
            g_variant_builder_add(&s_ip, "{sv}", "dns-data", string_array(dns));
        }
        if (search) {
            g_variant_builder_add(&s_ip, "{sv}", NM_SETTING_IP_CONFIG_DNS_SEARCH, string_array(search));
        } else if (dns) {
            // Without a search domain, use the server for every lookup.
            const char *all[] = {"~", NULL};
            g_variant_builder_add(&s_ip, "{sv}", NM_SETTING_IP_CONFIG_DNS_SEARCH, g_variant_new_strv(all, -1));
        }
        if (table >= 0) {
            g_variant_builder_add(&s_ip, "{sv}", NM_SETTING_IP_CONFIG_ROUTE_TABLE, g_variant_new_uint32((guint32)table));
        }
        g_variant_builder_add(&connection,
                              "{s@a{sv}}",
                              is_v4 ? NM_SETTING_IP4_CONFIG_SETTING_NAME : NM_SETTING_IP6_CONFIG_SETTING_NAME,
                              g_variant_builder_end(&s_ip));
    }

    if (addr_v4) {
        for (guint i = 0; i < addr_v4->len; i += 2) {
            g_free(addr_v4->pdata[i]);
        }
    }
    if (addr_v6) {
        for (guint i = 0; i < addr_v6->len; i += 2) {
            g_free(addr_v6->pdata[i]);
        }
    }

    NMConnection *result = sonic_nm_simple_connection_new_from_dbus(g_variant_builder_end(&connection));
    memset(content, 0, content_len);
    return result;
}
