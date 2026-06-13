/* f5_tls_prescan.c
 *
 * F5 BIG-IP tcpdump --f5 ssl TLS keylog pre-scan support.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <stdint.h>
#include <string.h>

#include <glib.h>

#include <app/application_flavor.h>
#include <wiretap/wtap.h>
#include <wiretap/secrets-types.h>
#include <epan/secrets.h>

#include "f5_tls_prescan.h"

static bool
buffer_contains_string(const wtap_rec *rec, const char *needle)
{
    const uint8_t *data;
    size_t data_len;
    size_t needle_len;

    if (rec == NULL || needle == NULL || needle[0] == '\0')
        return false;

    data = ws_buffer_start_ptr(&rec->data);
    data_len = ws_buffer_length(&rec->data);
    needle_len = strlen(needle);

    if (data_len < needle_len)
        return false;

    for (size_t i = 0; i <= data_len - needle_len; i++) {
        if (memcmp(data + i, needle, needle_len) == 0)
            return true;
    }

    return false;
}

/*
 * F5 BIG-IP tcpdump --f5 ssl captures store TLS secrets in F5 DPT TLS trailers.
 * The normal F5 trailer dissector can already turn those records into NSS
 * keylog lines, but it runs too late for the TLS dissector to use them on the
 * first pass. This pre-scan opens the same capture a second time, checks frame
 * 1 for the F5 fileinfo pseudo packet and "--f5 ssl", then parses the F5 DPT
 * TLS trailers directly. The resulting keylog blob is handed to the normal
 * secrets framework before the real packet-loading pass starts.
 */
#define F5_FILEINFO_MAGIC_LEN 28
static const uint8_t f5_fileinfo_magic[F5_FILEINFO_MAGIC_LEN] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0xff,
    'F', '5', '-', 'P', 's', 'e', 'u', 'd', 'o', '-', 'p', 'k', 't', 0
};

#define F5_DPT_MAGIC 0xf5deb0f5
#define F5_DPT_PROVIDER_TLS 4
#define F5_DPT_TLS_PRE13_STD 0
#define F5_DPT_TLS_13_STD 2
#define F5TLS_SECRET_LEN 48
#define F5TLS_RANDOM_LEN 32
#define F5TLS_HASH_LEN 64
#define F5TLS_T2V1_LEN 393

static uint16_t
f5_ntoh16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t
f5_ntoh32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
            (uint32_t)p[3];
}

typedef struct f5_prescan_conv {
    GByteArray *master_secret;
    GByteArray *client_random;
    GByteArray *erly_traf_sec;
    GByteArray *clnt_hs_sec;
    GByteArray *srvr_hs_sec;
    GByteArray *clnt_ap_sec;
    GByteArray *srvr_ap_sec;
} f5_prescan_conv_t;

static f5_prescan_conv_t *
f5_prescan_conv_new(void)
{
    f5_prescan_conv_t *conv = g_new0(f5_prescan_conv_t, 1);

    conv->master_secret = g_byte_array_new();
    conv->client_random = g_byte_array_new();
    conv->erly_traf_sec = g_byte_array_new();
    conv->clnt_hs_sec = g_byte_array_new();
    conv->srvr_hs_sec = g_byte_array_new();
    conv->clnt_ap_sec = g_byte_array_new();
    conv->srvr_ap_sec = g_byte_array_new();

    return conv;
}

static void
f5_prescan_conv_free(void *data)
{
    f5_prescan_conv_t *conv = (f5_prescan_conv_t *)data;

    if (conv == NULL)
        return;
    g_byte_array_unref(conv->master_secret);
    g_byte_array_unref(conv->client_random);
    g_byte_array_unref(conv->erly_traf_sec);
    g_byte_array_unref(conv->clnt_hs_sec);
    g_byte_array_unref(conv->srvr_hs_sec);
    g_byte_array_unref(conv->clnt_ap_sec);
    g_byte_array_unref(conv->srvr_ap_sec);
    g_free(conv);
}

static bool
f5_bytes_nonzero(const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0)
        return false;
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0)
            return true;
    }
    return false;
}

static bool
f5_update_bytes(GByteArray *dst, const uint8_t *src, size_t len)
{
    if (!f5_bytes_nonzero(src, len))
        return false;
    if (dst->len == len && memcmp(dst->data, src, len) == 0)
        return false;

    g_byte_array_set_size(dst, 0);
    g_byte_array_append(dst, src, (unsigned)len);
    return true;
}

static char *
f5_hex_string(const uint8_t *data, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    char *out = (char *)g_malloc(len * 2 + 1);

    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[data[i] >> 4];
        out[i * 2 + 1] = hex[data[i] & 0x0f];
    }
    out[len * 2] = '\0';
    return out;
}

static void
f5_add_keylog_line(GString *keylog, GHashTable *seen, const char *label,
    GByteArray *client_random, GByteArray *secret)
{
    char *cr_hex;
    char *secret_hex;
    char *line;

    if (client_random == NULL || secret == NULL || client_random->len == 0 || secret->len == 0)
        return;

    cr_hex = f5_hex_string(client_random->data, client_random->len);
    secret_hex = f5_hex_string(secret->data, secret->len);
    line = g_strdup_printf("%s %s %s", label, cr_hex, secret_hex);
    g_free(cr_hex);
    g_free(secret_hex);

    if (!g_hash_table_contains(seen, line)) {
        g_hash_table_add(seen, g_strdup(line));
        g_string_append(keylog, line);
        g_string_append_c(keylog, '\n');
    }
    g_free(line);
}

static bool
f5_first_frame_has_ssl_fileinfo(const wtap_rec *rec)
{
    const uint8_t *data;
    size_t len;

    if (rec == NULL || rec->rec_type != REC_TYPE_PACKET)
        return false;

    data = ws_buffer_start_ptr(&rec->data);
    len = ws_buffer_length(&rec->data);

    if (len < F5_FILEINFO_MAGIC_LEN || memcmp(data, f5_fileinfo_magic, F5_FILEINFO_MAGIC_LEN) != 0)
        return false;

    return buffer_contains_string(rec, "--f5 ssl");
}

static char *
f5_conv_key_from_packet(const uint8_t *pkt, size_t len)
{
    uint16_t et;
    size_t off = 14;

    if (pkt == NULL || len < 14)
        return g_strdup("frame");

    et = f5_ntoh16(pkt + 12);
    while ((et == 0x8100 || et == 0x88a8 || et == 0x9100) && len >= off + 4) {
        et = f5_ntoh16(pkt + off + 2);
        off += 4;
    }

    if (et == 0x0800 && len >= off + 20) {
        unsigned ihl = (pkt[off] & 0x0f) * 4;
        if (pkt[off + 9] == 6 && ihl >= 20 && len >= off + ihl + 4) {
            const uint8_t *src = pkt + off + 12;
            const uint8_t *dst = pkt + off + 16;
            uint16_t sport = f5_ntoh16(pkt + off + ihl);
            uint16_t dport = f5_ntoh16(pkt + off + ihl + 2);
            int cmp = memcmp(src, dst, 4);
            if (cmp > 0 || (cmp == 0 && sport > dport)) {
                const uint8_t *tmpa = src; src = dst; dst = tmpa;
                uint16_t tmpp = sport; sport = dport; dport = tmpp;
            }
            return g_strdup_printf("tcp4:%02x%02x%02x%02x:%u-%02x%02x%02x%02x:%u",
                src[0], src[1], src[2], src[3], sport,
                dst[0], dst[1], dst[2], dst[3], dport);
        }
    } else if (et == 0x86dd && len >= off + 40) {
        if (pkt[off + 6] == 6 && len >= off + 44) {
            const uint8_t *src = pkt + off + 8;
            const uint8_t *dst = pkt + off + 24;
            uint16_t sport = f5_ntoh16(pkt + off + 40);
            uint16_t dport = f5_ntoh16(pkt + off + 42);
            int cmp = memcmp(src, dst, 16);
            if (cmp > 0 || (cmp == 0 && sport > dport)) {
                const uint8_t *tmpa = src; src = dst; dst = tmpa;
                uint16_t tmpp = sport; sport = dport; dport = tmpp;
            }
            char *src_hex = f5_hex_string(src, 16);
            char *dst_hex = f5_hex_string(dst, 16);
            char *key = g_strdup_printf("tcp6:%s:%u-%s:%u", src_hex, sport, dst_hex, dport);
            g_free(src_hex);
            g_free(dst_hex);
            return key;
        }
    }

    return g_strdup("frame");
}

static void
f5_parse_tls_tlv(const uint8_t *tlv, size_t tlv_len, f5_prescan_conv_t *conv,
    GString *keylog, GHashTable *seen)
{
    uint16_t provider;
    uint16_t type;
    uint16_t len;
    uint16_t ver;

    if (tlv == NULL || conv == NULL || tlv_len < 8)
        return;

    provider = f5_ntoh16(tlv);
    type     = f5_ntoh16(tlv + 2);
    len      = f5_ntoh16(tlv + 4);
    ver      = f5_ntoh16(tlv + 6);

    if (provider != F5_DPT_PROVIDER_TLS || len < 8 || len > tlv_len)
        return;

    if (type == F5_DPT_TLS_PRE13_STD && ver == 0) {
        const uint8_t *ms;
        const uint8_t *cr;
        bool ms_changed;

        if (len < 8 + F5TLS_SECRET_LEN + F5TLS_RANDOM_LEN)
            return;

        ms = tlv + 8;
        cr = tlv + 8 + F5TLS_SECRET_LEN;
        f5_update_bytes(conv->client_random, cr, F5TLS_RANDOM_LEN);
        ms_changed = f5_update_bytes(conv->master_secret, ms, F5TLS_SECRET_LEN);
        if (conv->client_random->len != 0 && ms_changed) {
            f5_add_keylog_line(keylog, seen, "CLIENT_RANDOM", conv->client_random, conv->master_secret);
        }
    } else if (type == F5_DPT_TLS_13_STD && (ver == 0 || ver == 1)) {
        unsigned secret_len;
        size_t o = 9;
        bool ets_changed = false;
        bool chs_changed;
        bool shs_changed;
        bool cap_changed;
        bool sap_changed;

        if (len < 9)
            return;
        secret_len = tlv[8];
        if (secret_len == 0 || secret_len > F5TLS_HASH_LEN)
            return;

        if (ver == 1) {
            if (o + secret_len > len)
                return;
            ets_changed = f5_update_bytes(conv->erly_traf_sec, tlv + o, secret_len);
            o += F5TLS_HASH_LEN;
        } else if (ver == 0 && len == F5TLS_T2V1_LEN) {
            o += F5TLS_HASH_LEN;
        }

        if (o + (4 * F5TLS_HASH_LEN) + F5TLS_RANDOM_LEN > len)
            return;

        chs_changed = f5_update_bytes(conv->clnt_hs_sec, tlv + o, secret_len);
        o += F5TLS_HASH_LEN;
        shs_changed = f5_update_bytes(conv->srvr_hs_sec, tlv + o, secret_len);
        o += F5TLS_HASH_LEN;
        cap_changed = f5_update_bytes(conv->clnt_ap_sec, tlv + o, secret_len);
        o += F5TLS_HASH_LEN;
        sap_changed = f5_update_bytes(conv->srvr_ap_sec, tlv + o, secret_len);
        o += F5TLS_HASH_LEN;
        f5_update_bytes(conv->client_random, tlv + o, F5TLS_RANDOM_LEN);

        if (conv->client_random->len != 0) {
            if (ets_changed)
                f5_add_keylog_line(keylog, seen, "CLIENT_EARLY_TRAFFIC_SECRET", conv->client_random, conv->erly_traf_sec);
            if (cap_changed)
                f5_add_keylog_line(keylog, seen, "CLIENT_TRAFFIC_SECRET_0", conv->client_random, conv->clnt_ap_sec);
            if (sap_changed)
                f5_add_keylog_line(keylog, seen, "SERVER_TRAFFIC_SECRET_0", conv->client_random, conv->srvr_ap_sec);
            if (chs_changed)
                f5_add_keylog_line(keylog, seen, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", conv->client_random, conv->clnt_hs_sec);
            if (shs_changed)
                f5_add_keylog_line(keylog, seen, "SERVER_HANDSHAKE_TRAFFIC_SECRET", conv->client_random, conv->srvr_hs_sec);
        }
    }
}

static void
f5_parse_dpt_packet(const uint8_t *pkt, size_t pkt_len, f5_prescan_conv_t *conv,
    GString *keylog, GHashTable *seen)
{
    for (size_t i = 0; i + 8 <= pkt_len; i++) {
        uint16_t dpt_len;
        uint16_t dpt_ver;
        size_t end;
        size_t o;

        if (f5_ntoh32(pkt + i) != F5_DPT_MAGIC)
            continue;

        dpt_len = f5_ntoh16(pkt + i + 4);
        dpt_ver = f5_ntoh16(pkt + i + 6);
        if (dpt_ver != 1 || dpt_len < 8 || i + dpt_len > pkt_len)
            continue;

        o = i + 8;
        end = i + dpt_len;
        while (o + 8 <= end) {
            uint16_t tlv_len = f5_ntoh16(pkt + o + 4);
            if (tlv_len < 8 || o + tlv_len > end)
                break;
            f5_parse_tls_tlv(pkt + o, tlv_len, conv, keylog, seen);
            o += tlv_len;
        }
    }
}

void
cf_prescan_f5_tls_keylog(capture_file *cf)
{
    wtap *wth;
    wtap_rec rec;
    char *err_info = NULL;
    int err = 0;
    int64_t data_offset = 0;
    GHashTable *convs;
    GHashTable *seen;
    GString *keylog;

    if (cf == NULL || cf->filename == NULL)
        return;

    wth = wtap_open_offline(cf->filename, cf->open_type, &err, &err_info, true,
        application_configuration_environment_prefix());
    if (wth == NULL) {
        g_free(err_info);
        return;
    }

    wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);

    if (!wtap_read(wth, &rec, &err, &err_info, &data_offset)) {
        goto cleanup_wtap;
    }

    if (!f5_first_frame_has_ssl_fileinfo(&rec)) {
        goto cleanup_wtap;
    }

    convs = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, f5_prescan_conv_free);
    seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    keylog = g_string_new(NULL);

    do {
        const uint8_t *pkt;
        size_t pkt_len;
        char *conv_key;
        f5_prescan_conv_t *conv;

        if (rec.rec_type != REC_TYPE_PACKET)
            continue;

        pkt = ws_buffer_start_ptr(&rec.data);
        pkt_len = ws_buffer_length(&rec.data);
        conv_key = f5_conv_key_from_packet(pkt, pkt_len);
        conv = (f5_prescan_conv_t *)g_hash_table_lookup(convs, conv_key);
        if (conv == NULL) {
            conv = f5_prescan_conv_new();
            g_hash_table_insert(convs, conv_key, conv);
        } else {
            g_free(conv_key);
        }
        f5_parse_dpt_packet(pkt, pkt_len, conv, keylog, seen);
    } while (wtap_rec_reset(&rec), wtap_read(wth, &rec, &err, &err_info, &data_offset));

    if (keylog->len > 0 && keylog->len <= G_MAXUINT) {
        secrets_wtap_callback(SECRETS_TYPE_TLS, keylog->str, (unsigned)keylog->len);
    }

    g_string_free(keylog, TRUE);
    g_hash_table_destroy(seen);
    g_hash_table_destroy(convs);

cleanup_wtap:
    g_free(err_info);
    wtap_rec_cleanup(&rec);
    wtap_close(wth);
}
