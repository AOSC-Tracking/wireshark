/* packet-qmux.c
 * Routines for QMux (draft-ietf-quic-qmux) dissection
 * Copyright 2026, Lucas Pardue <lucas@lucaspardue.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * See https://www.ietf.org/archive/id/draft-ietf-quic-qmux-01.txt
 *
 * QMux multiplexes QUIC-style streams over TLS. It reuses QUIC v1 frame
 * formats; QUIC frame parsing is shared via dissect_quic_frame_type_for_qmux().
 */

#include <config.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include <epan/conversation.h>
#include <epan/follow.h>
#include <epan/addr_resolv.h>
#include "packet-tls.h"
#include "packet-tls-utils.h"
#include "packet-tcp.h"
#include "packet-quic.h"

/* Prototypes */
void proto_reg_handoff_qmux(void);
void proto_register_qmux(void);

/* Initialize the protocol and registered fields */
static int proto_qmux;

static int hf_qmux_record;
static int hf_qmux_record_size;
static int hf_qmux_frame_type;

/* QX_TRANSPORT_PARAMETERS */
static int hf_qmux_tp_length;
static int hf_qmux_tp_parameter;
static int hf_qmux_tp_parameter_type;
static int hf_qmux_tp_parameter_length;
static int hf_qmux_tp_parameter_value;
static int hf_qmux_tp_max_idle_timeout;
static int hf_qmux_tp_initial_max_data;
static int hf_qmux_tp_initial_max_stream_data_bidi_local;
static int hf_qmux_tp_initial_max_stream_data_bidi_remote;
static int hf_qmux_tp_initial_max_stream_data_uni;
static int hf_qmux_tp_initial_max_streams_bidi;
static int hf_qmux_tp_initial_max_streams_uni;
static int hf_qmux_tp_max_record_size;

static int hf_qmux_ping_sequence;

static expert_field ei_qmux_ft_prohibited;
static expert_field ei_qmux_record_truncated;
static expert_field ei_qmux_tp_prohibited;

static int ett_qmux;
static int ett_qmux_record;
static int ett_qmux_ft;
static int ett_qmux_tp_parameter;

static int hf_qmux_connection_number;

static dissector_handle_t qmux_handle;
static dissector_table_t  qmux_proto_dissector_table;
static dissector_table_t  quic_proto_dissector_table;          /* looked up at handoff */
static dissector_table_t  quic_datagram_proto_dissector_table; /* looked up at handoff */

static int qmux_follow_tap;
static unsigned qmux_connections_count;

typedef struct qmux_follow_tap_data {
    tvbuff_t   *tvb;
    uint64_t    stream_id;
    uint32_t    conn_number;
    bool        from_server;
} qmux_follow_tap_data_t;

/* Look up a dissector handle by ALPN, stripping "qx-NN" suffix to find
 * the base protocol (e.g. "h3qx-01" -> "h3"). */
static dissector_handle_t
qmux_find_dissector_for_alpn(dissector_table_t table, const char *alpn, wmem_allocator_t *pool)
{
    dissector_handle_t handle = dissector_get_string_handle(table, alpn);
    if (!handle) {
        const char *qx = strstr(alpn, "qx-");
        if (qx) {
            char *base = wmem_strndup(pool, alpn, (size_t)(qx - alpn));
            handle = dissector_get_string_handle(table, base);
        }
    }
    return handle;
}

static void
qmux_init(void)
{
    qmux_connections_count = 0;
}

/* Per-connection QMux state, stored as conversation data. */
typedef struct qmux_conn_info {
    struct quic_info_data *quic_info;
    dissector_handle_t     app_handle;
    uint32_t               number;       /* Connection number for Follow Stream */
    wmem_list_t           *streams_list; /* Ordered list of stream IDs seen */
    wmem_map_t            *streams_map;  /* Map pinfo->num -> first stream_id in frame */
    bool                   from_server;  /* Direction of current packet */
} qmux_conn_info_t;

static qmux_conn_info_t *
qmux_get_conn_info(packet_info *pinfo)
{
    conversation_t    *conv;
    qmux_conn_info_t  *conn;

    conv = find_or_create_conversation(pinfo);
    conn = (qmux_conn_info_t *)conversation_get_proto_data(conv, proto_qmux);
    if (conn) {
        return conn;
    }

    /* First time seeing this connection -- resolve app protocol from ALPN.
     * Temporarily decrement TLS proto depth so tls_get_alpn() finds the
     * correct session (TLS increments it before calling subdissectors). */
    conn = wmem_new0(wmem_file_scope(), qmux_conn_info_t);

    dissector_handle_t app_handle = NULL;
    int proto_tls_id = proto_get_id_by_filter_name("tls");
    unsigned depth = p_get_proto_depth(pinfo, proto_tls_id);
    if (depth > 0) {
        p_set_proto_depth(pinfo, proto_tls_id, depth - 1);
    }
    const char *alpn = tls_get_alpn(pinfo);
    p_set_proto_depth(pinfo, proto_tls_id, depth);

    if (alpn) {
        app_handle = qmux_find_dissector_for_alpn(quic_proto_dissector_table, alpn, pinfo->pool);
    }

    dissector_handle_t app_datagram_handle = NULL;
    if (alpn && quic_datagram_proto_dissector_table) {
        app_datagram_handle = qmux_find_dissector_for_alpn(quic_datagram_proto_dissector_table, alpn, pinfo->pool);
    }

    conn->app_handle = app_handle;
    conn->number = qmux_connections_count++;
    conn->quic_info = quic_info_data_create_for_qmux(app_handle, app_datagram_handle);
    conversation_add_proto_data(conv, proto_qmux, conn);
    return conn;
}

/* QMux-specific frame types */
#define QMUX_FT_QX_TRANSPORT_PARAMETERS  UINT64_C(0x3f5153300d0a0d0a)
#define QMUX_FT_QX_PING_REQUEST          UINT64_C(0x348c67529ef8c7bd)
#define QMUX_FT_QX_PING_RESPONSE         UINT64_C(0x348c67529ef8c7be)

/* Frame types that are prohibited in QMux (Section 4 of draft-ietf-quic-qmux-01) */
static bool
qmux_frame_type_is_prohibited(uint64_t frame_type)
{
    switch (frame_type) {
    case 0x01: /* PING */
    case 0x02: /* ACK */
    case 0x03: /* ACK_ECN */
    case 0x06: /* CRYPTO */
    case 0x07: /* NEW_TOKEN */
    case 0x18: /* NEW_CONNECTION_ID */
    case 0x19: /* RETIRE_CONNECTION_ID */
    case 0x1a: /* PATH_CHALLENGE */
    case 0x1b: /* PATH_RESPONSE */
    case 0x1e: /* HANDSHAKE_DONE */
        return true;
    default:
        return false;
    }
}

/* QUIC Transport Parameter IDs (Section 18.2 of RFC 9000) */
#define QMUX_TP_ID_MAX_IDLE_TIMEOUT                     0x01
#define QMUX_TP_ID_INITIAL_MAX_DATA                     0x04
#define QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL   0x05
#define QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE  0x06
#define QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_UNI          0x07
#define QMUX_TP_ID_INITIAL_MAX_STREAMS_BIDI             0x08
#define QMUX_TP_ID_INITIAL_MAX_STREAMS_UNI              0x09

/* max_datagram_frame_size (RFC 9221, permitted per QMux Section 9.1) */
#define QMUX_TP_ID_MAX_DATAGRAM_FRAME_SIZE              0x20

/* QMux transport parameter IDs */
#define QMUX_TP_MAX_RECORD_SIZE           UINT64_C(0x0571c59429cd0845)

static const val64_string qmux_tp_id_vals[] = {
    { QMUX_TP_ID_MAX_IDLE_TIMEOUT,                    "max_idle_timeout" },
    { QMUX_TP_ID_INITIAL_MAX_DATA,                    "initial_max_data" },
    { QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,  "initial_max_stream_data_bidi_local" },
    { QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, "initial_max_stream_data_bidi_remote" },
    { QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_UNI,         "initial_max_stream_data_uni" },
    { QMUX_TP_ID_INITIAL_MAX_STREAMS_BIDI,            "initial_max_streams_bidi" },
    { QMUX_TP_ID_INITIAL_MAX_STREAMS_UNI,             "initial_max_streams_uni" },
    { QMUX_TP_ID_MAX_DATAGRAM_FRAME_SIZE,             "max_datagram_frame_size" },
    { QMUX_TP_MAX_RECORD_SIZE,                        "max_record_size" },
    { 0, NULL }
};

static const char *
qmux_tp_id_name(uint64_t tp_id)
{
    const char *name = try_val64_to_str(tp_id, qmux_tp_id_vals);
    return name ? name : "Unknown";
}

/* Prohibited QUIC v1 transport parameters (Section 5.1). Extension TPs
 * like max_datagram_frame_size are permitted. */
static bool
qmux_tp_is_prohibited(uint64_t tp_id)
{
    switch (tp_id) {
    case 0x00: /* original_destination_connection_id */
    case 0x02: /* stateless_reset_token */
    case 0x03: /* max_udp_payload_size */
    case 0x0a: /* ack_delay_exponent */
    case 0x0b: /* max_ack_delay */
    case 0x0c: /* disable_active_migration */
    case 0x0d: /* preferred_address */
    case 0x0e: /* active_connection_id_limit */
    case 0x0f: /* initial_source_connection_id */
    case 0x10: /* retry_source_connection_id */
        return true;
    default:
        return false;
    }
}

static void
dissect_qmux_transport_parameters(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                                  unsigned offset, unsigned end_offset)
{
    while (offset < end_offset) {
        uint64_t    param_id;
        uint64_t    param_len;
        int32_t     len_id, len_len;
        unsigned    param_start = offset;
        proto_item *ti_param;
        proto_tree *param_tree;

        ti_param = proto_tree_add_item(tree, hf_qmux_tp_parameter, tvb, offset, 1, ENC_NA);
        param_tree = proto_item_add_subtree(ti_param, ett_qmux_tp_parameter);

        proto_tree_add_item_ret_varint(param_tree, hf_qmux_tp_parameter_type, tvb, offset, -1, ENC_VARINT_QUIC, &param_id, &len_id);
        offset += len_id;

        proto_tree_add_item_ret_varint(param_tree, hf_qmux_tp_parameter_length, tvb, offset, -1, ENC_VARINT_QUIC, &param_len, &len_len);
        offset += len_len;

        proto_item_set_text(ti_param, "Parameter: %s (len=%u)", qmux_tp_id_name(param_id), (unsigned)param_len);

        if (param_len > 0) {
            proto_tree_add_item(param_tree, hf_qmux_tp_parameter_value, tvb, offset, (int)param_len, ENC_NA);
        }

        /* Parse known parameter values */
        int hf_field = -1;
        const char *fmt = " = %" PRIu64;
        switch (param_id) {
        case QMUX_TP_ID_MAX_IDLE_TIMEOUT:
            hf_field = hf_qmux_tp_max_idle_timeout;
            fmt = " = %" PRIu64 " ms";
            break;
        case QMUX_TP_ID_INITIAL_MAX_DATA:
            hf_field = hf_qmux_tp_initial_max_data; break;
        case QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
            hf_field = hf_qmux_tp_initial_max_stream_data_bidi_local; break;
        case QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
            hf_field = hf_qmux_tp_initial_max_stream_data_bidi_remote; break;
        case QMUX_TP_ID_INITIAL_MAX_STREAM_DATA_UNI:
            hf_field = hf_qmux_tp_initial_max_stream_data_uni; break;
        case QMUX_TP_ID_INITIAL_MAX_STREAMS_BIDI:
            hf_field = hf_qmux_tp_initial_max_streams_bidi; break;
        case QMUX_TP_ID_INITIAL_MAX_STREAMS_UNI:
            hf_field = hf_qmux_tp_initial_max_streams_uni; break;
        case QMUX_TP_MAX_RECORD_SIZE:
            hf_field = hf_qmux_tp_max_record_size; break;
        default:
            /* Flag prohibited QUIC v1 transport parameters */
            if (qmux_tp_is_prohibited(param_id)) {
                expert_add_info_format(pinfo, ti_param, &ei_qmux_tp_prohibited,
                                       "Transport parameter 0x%" PRIx64 " is not permitted in QMux", param_id);
            }
            break;
        }

        if (hf_field != -1) {
            uint64_t value;
            int32_t lenvar;
            proto_tree_add_item_ret_varint(param_tree, hf_field, tvb, offset, -1, ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_param, fmt, value);
        }

        offset = param_start + len_id + len_len + (unsigned)param_len;
        proto_item_set_len(ti_param, offset - param_start);
    }
}

/* Follow QMux Stream {{{ */

typedef struct qmux_follow_stream {
    unsigned num;
    uint64_t stream_id;
} qmux_follow_stream_t;

static uint32_t
get_qmux_connections_count(void)
{
    return qmux_connections_count;
}

static char *
qmux_follow_conv_filter(epan_dissect_t *edt _U_, packet_info *pinfo, unsigned *stream, unsigned *sub_stream)
{
    qmux_conn_info_t *conn = (qmux_conn_info_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_qmux, 0);
    if (!conn) {
        conversation_t *conv = find_conversation_pinfo(pinfo, 0);
        if (conv) {
            conn = (qmux_conn_info_t *)conversation_get_proto_data(conv, proto_qmux);
        }
    }
    if (!conn) return NULL;

    qmux_follow_stream_t *s = NULL;
    if (conn->streams_map) {
        s = (qmux_follow_stream_t *)wmem_map_lookup(conn->streams_map, GUINT_TO_POINTER(pinfo->num));
    }
    if (s) {
        *stream = conn->number;
        *sub_stream = (unsigned)s->stream_id;
        return ws_strdup_printf("qmux.connection.number eq %u and quic.stream.stream_id eq %u", conn->number, *sub_stream);
    }

    return NULL;
}

static char *
qmux_follow_index_filter(unsigned stream, unsigned sub_stream)
{
    return ws_strdup_printf("qmux.connection.number eq %u and quic.stream.stream_id eq %u", stream, sub_stream);
}

static bool
qmux_get_sub_stream_id(unsigned streamid _U_, unsigned sub_stream_id _U_, bool le _U_, unsigned *sub_stream_id_out _U_)
{
    /* TODO: implement sub-stream navigation */
    return false;
}

static tap_packet_status
follow_qmux_tap_listener(void *tapdata, packet_info *pinfo, epan_dissect_t *edt _U_, const void *data, tap_flags_t flags _U_)
{
    follow_record_t *follow_record;
    follow_info_t *follow_info = (follow_info_t *)tapdata;
    const qmux_follow_tap_data_t *follow_data = (const qmux_follow_tap_data_t *)data;

    /* Filter by QUIC stream ID */
    if (follow_info->substream_id != SUBSTREAM_UNUSED &&
        (uint64_t)follow_info->substream_id != follow_data->stream_id) {
        return TAP_PACKET_DONT_REDRAW;
    }

    follow_record = g_new(follow_record_t, 1);

    unsigned length = tvb_captured_length(follow_data->tvb);
    follow_record->data = g_byte_array_sized_new(length);
    follow_record->data = g_byte_array_append(follow_record->data, tvb_get_ptr(follow_data->tvb, 0, length), length);
    follow_record->packet_num = pinfo->fd->num;
    follow_record->abs_ts = pinfo->fd->abs_ts;

    if (follow_data->from_server) {
        follow_record->is_server = true;
        if (follow_info->client_port == 0) {
            follow_info->server_port = pinfo->srcport;
            copy_address(&follow_info->server_ip, &pinfo->src);
            follow_info->client_port = pinfo->destport;
            copy_address(&follow_info->client_ip, &pinfo->dst);
        }
    } else {
        follow_record->is_server = false;
        if (follow_info->client_port == 0) {
            follow_info->client_port = pinfo->srcport;
            copy_address(&follow_info->client_ip, &pinfo->src);
            follow_info->server_port = pinfo->destport;
            copy_address(&follow_info->server_ip, &pinfo->dst);
        }
    }

    follow_info->bytes_written[follow_record->is_server] += follow_record->data->len;
    follow_info->payload = g_list_prepend(follow_info->payload, follow_record);
    return TAP_PACKET_DONT_REDRAW;
}

/* Parse enough of a STREAM frame header to extract stream_id and data
 * location for the follow tap, before delegating to the QUIC parser. */
static void
qmux_follow_stream(tvbuff_t *tvb, packet_info *pinfo, unsigned offset,
                   uint64_t frame_type, qmux_conn_info_t *conn)
{
    int32_t  lenvar;
    uint64_t stream_id, length, dummy_val;
    unsigned data_offset;

    offset += 1; /* frame type is 1 byte for 0x08-0x0f */

    proto_tree_add_item_ret_varint(NULL, hf_qmux_frame_type, tvb, offset, -1, ENC_VARINT_QUIC, &stream_id, &lenvar);
    offset += lenvar;

    if (frame_type & 0x04) { /* OFF bit */
        proto_tree_add_item_ret_varint(NULL, hf_qmux_frame_type, tvb, offset, -1, ENC_VARINT_QUIC, &dummy_val, &lenvar);
        offset += lenvar;
    }

    if (frame_type & 0x02) { /* LEN bit */
        proto_tree_add_item_ret_varint(NULL, hf_qmux_frame_type, tvb, offset, -1, ENC_VARINT_QUIC, &length, &lenvar);
        offset += lenvar;
    } else {
        length = tvb_reported_length_remaining(tvb, offset);
    }
    data_offset = offset;

    /* Track stream ID for this frame (for conv_filter) */
    if (!PINFO_FD_VISITED(pinfo)) {
        if (!conn->streams_list) {
            conn->streams_list = wmem_list_new(wmem_file_scope());
        }
        if (!wmem_list_find(conn->streams_list, GUINT_TO_POINTER((unsigned)stream_id))) {
            wmem_list_insert_sorted(conn->streams_list, GUINT_TO_POINTER((unsigned)stream_id),
                                    wmem_compare_uint);
        }

        if (!conn->streams_map) {
            conn->streams_map = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
        }
        if (!wmem_map_lookup(conn->streams_map, GUINT_TO_POINTER(pinfo->num))) {
            qmux_follow_stream_t *s = wmem_new0(wmem_file_scope(), qmux_follow_stream_t);
            s->num = pinfo->num;
            s->stream_id = stream_id;
            wmem_map_insert(conn->streams_map, GUINT_TO_POINTER(s->num), s);
        }
    }

    /* Queue follow tap data */
    if (length > 0) {
        qmux_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, qmux_follow_tap_data_t);
        follow_data->tvb = tvb_new_subset_length(tvb, data_offset, (int)length);
        follow_data->stream_id = stream_id;
        follow_data->conn_number = conn->number;
        follow_data->from_server = conn->from_server;
        tap_queue_packet(qmux_follow_tap, pinfo, follow_data);
    }
}

/* Follow QMux Stream }}} */

/* Dissect a single frame within a QMux Record. QMux-specific frames are
 * handled here; permitted QUIC frames are delegated to the QUIC parser. */
static unsigned
dissect_qmux_frame(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                   unsigned offset, unsigned record_end, qmux_conn_info_t *conn)
{
    uint64_t    frame_type;
    int32_t     lenft;
    unsigned    orig_offset = offset;

    /* Peek at the frame type; the QUIC parser will re-read it if we delegate. */
    proto_tree_add_item_ret_varint(NULL, hf_qmux_frame_type, tvb, offset, -1, ENC_VARINT_QUIC, &frame_type, &lenft);

    /* QMux-specific frame types */
    if (frame_type == QMUX_FT_QX_TRANSPORT_PARAMETERS) {
        proto_item *ti_ft;
        proto_tree *ft_tree;
        uint64_t tp_length;
        int32_t  lenvar;

        ti_ft = proto_tree_add_item(tree, hf_qmux_frame_type, tvb, offset, 1, ENC_NA);
        ft_tree = proto_item_add_subtree(ti_ft, ett_qmux_ft);
        proto_item_set_text(ti_ft, "QX_TRANSPORT_PARAMETERS");
        offset += lenft;

        col_append_str(pinfo->cinfo, COL_INFO, ", QX_TP");

        proto_tree_add_item_ret_varint(ft_tree, hf_qmux_tp_length, tvb, offset, -1, ENC_VARINT_QUIC, &tp_length, &lenvar);
        offset += lenvar;

        dissect_qmux_transport_parameters(tvb, pinfo, ft_tree, offset, offset + (unsigned)tp_length);
        offset += (unsigned)tp_length;

        proto_item_set_len(ti_ft, offset - orig_offset);
        return offset;
    }

    if (frame_type == QMUX_FT_QX_PING_REQUEST || frame_type == QMUX_FT_QX_PING_RESPONSE) {
        proto_item *ti_ft;
        proto_tree *ft_tree;
        int32_t lenvar;
        uint64_t seq;

        ti_ft = proto_tree_add_item(tree, hf_qmux_frame_type, tvb, offset, 1, ENC_NA);
        ft_tree = proto_item_add_subtree(ti_ft, ett_qmux_ft);
        proto_item_set_text(ti_ft, frame_type == QMUX_FT_QX_PING_REQUEST ? "QX_PING (request)" : "QX_PING (response)");
        offset += lenft;

        col_append_str(pinfo->cinfo, COL_INFO,
                       frame_type == QMUX_FT_QX_PING_REQUEST ? ", QX_PING" : ", QX_PONG");

        proto_tree_add_item_ret_varint(ft_tree, hf_qmux_ping_sequence, tvb, offset, -1, ENC_VARINT_QUIC, &seq, &lenvar);
        offset += lenvar;

        proto_item_append_text(ti_ft, " seq=%" PRIu64, seq);
        proto_item_set_len(ti_ft, offset - orig_offset);
        return offset;
    }

    /* Prohibited frames */
    if (qmux_frame_type_is_prohibited(frame_type)) {
        proto_item *ti_ft;

        ti_ft = proto_tree_add_item(tree, hf_qmux_frame_type, tvb, offset, lenft, ENC_NA);
        proto_item_set_text(ti_ft, "Prohibited Frame (0x%02x)", (unsigned)frame_type);
        expert_add_info_format(pinfo, ti_ft, &ei_qmux_ft_prohibited,
                               "Frame type 0x%02x is prohibited in QMux", (unsigned)frame_type);
        offset += lenft;
        /* Can't determine length of prohibited frame, skip to end of record */
        return record_end;
    }

    /* Permitted QUIC frame -- delegate to the QUIC parser.
     * For STREAM frames, extract follow tap data first. */
    if (frame_type >= 0x08 && frame_type <= 0x0f) {
        qmux_follow_stream(tvb, pinfo, offset, frame_type, conn);
    }

    return (unsigned)dissect_quic_frame_type_for_qmux(tvb, pinfo, tree,
                                                      offset, conn->quic_info,
                                                      conn->from_server);
}

/* Main QMux dissector. */
static int
dissect_qmux(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *qmux_tree;
    unsigned    offset = 0;
    unsigned    tvb_len = tvb_reported_length(tvb);
    int         record_num = 0;
    qmux_conn_info_t *conn;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "QMux");
    col_clear(pinfo->cinfo, COL_INFO);

    conn = qmux_get_conn_info(pinfo);
    /* TLS sets match_uint to the server port before calling subdissectors. */
    conn->from_server = (pinfo->srcport == pinfo->match_uint);
    if (!PINFO_FD_VISITED(pinfo)) {
        p_add_proto_data(wmem_file_scope(), pinfo, proto_qmux, 0, conn);
    }

    ti = proto_tree_add_item(tree, proto_qmux, tvb, 0, -1, ENC_NA);
    qmux_tree = proto_item_add_subtree(ti, ett_qmux);

    {
        proto_item *ti_conn = proto_tree_add_uint(qmux_tree, hf_qmux_connection_number, tvb, 0, 0, conn->number);
        proto_item_set_generated(ti_conn);
    }

    while (offset < tvb_len) {
        uint64_t record_size;
        int32_t  lenvar;
        unsigned record_start = offset;
        unsigned record_end;
        proto_item *ti_record;
        proto_tree *record_tree;

        /* Parse the varint Size field. */
        int remaining = tvb_reported_length_remaining(tvb, offset);
        if (remaining <= 0) {
            break;
        }

        uint8_t first_byte = tvb_get_uint8(tvb, offset);
        unsigned varint_len = 1U << (first_byte >> 6);
        if ((unsigned)remaining < varint_len) {
            if (pinfo->can_desegment) {
                pinfo->desegment_offset = offset;
                pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
                return tvb_captured_length(tvb);
            }
            break;
        }

        /* Read the Size but don't add to tree yet -- it goes inside the record subtree. */
        proto_tree_add_item_ret_varint(NULL, hf_qmux_record_size, tvb, offset, -1, ENC_VARINT_QUIC, &record_size, &lenvar);

        record_end = offset + lenvar + (unsigned)record_size;
        if (record_end > tvb_len) {
            /* Request TLS desegmentation. */
            if (pinfo->can_desegment) {
                pinfo->desegment_offset = offset;
                pinfo->desegment_len = record_end - tvb_len;
                return tvb_captured_length(tvb);
            }
            /* Can't desegment */
            expert_add_info(pinfo, NULL, &ei_qmux_record_truncated);
            record_end = tvb_len;
        }

        ti_record = proto_tree_add_item(qmux_tree, hf_qmux_record, tvb, record_start, record_end - record_start, ENC_NA);
        record_tree = proto_item_add_subtree(ti_record, ett_qmux_record);
        proto_item_set_text(ti_record, "QMux Record %d (Size: %" PRIu64 ")", record_num, record_size);

        proto_tree_add_item_ret_varint(record_tree, hf_qmux_record_size, tvb, offset, -1, ENC_VARINT_QUIC, &record_size, &lenvar);
        offset += lenvar;

        /* Dissect frames within this record */
        while (offset < record_end) {
            unsigned new_offset = dissect_qmux_frame(tvb, pinfo, record_tree, offset, record_end, conn);
            if (new_offset <= offset) {
                break;
            }
            offset = new_offset;
        }

        offset = record_end;
        record_num++;
    }

    if (record_num > 0) {
        col_prepend_fstr(pinfo->cinfo, COL_INFO, "[%d record%s]", record_num, record_num > 1 ? "s" : "");
    }

    return tvb_captured_length(tvb);
}

void
proto_register_qmux(void)
{
    expert_module_t *expert_qmux;

    static hf_register_info hf[] = {
        /* Record-level */
        { &hf_qmux_record,
          { "QMux Record", "qmux.record",
            FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_qmux_record_size,
          { "Record Size", "qmux.record.size",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Size of the Frames field in this QMux Record", HFILL }
        },

        { &hf_qmux_connection_number,
          { "Connection Number", "qmux.connection.number",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            "Connection identifier within this capture file", HFILL }
        },

        /* QMux-specific frame type (for QX_TP, QX_PING, prohibited frames) */
        { &hf_qmux_frame_type,
          { "Frame Type", "qmux.frame_type",
            FT_UINT64, BASE_HEX, NULL, 0x0,
            NULL, HFILL }
        },

        /* QX_TRANSPORT_PARAMETERS */
        { &hf_qmux_tp_length,
          { "Length", "qmux.tp.length",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Length of transport parameters data", HFILL }
        },
        { &hf_qmux_tp_parameter,
          { "Transport Parameter", "qmux.tp.parameter",
            FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_qmux_tp_parameter_type,
          { "Parameter ID", "qmux.tp.parameter.type",
            FT_UINT64, BASE_HEX | BASE_VAL64_STRING, VALS64(qmux_tp_id_vals), 0x0,
            NULL, HFILL }
        },
        { &hf_qmux_tp_parameter_length,
          { "Parameter Length", "qmux.tp.parameter.length",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_qmux_tp_parameter_value,
          { "Parameter Value", "qmux.tp.parameter.value",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_qmux_tp_max_idle_timeout,
          { "max_idle_timeout", "qmux.tp.max_idle_timeout",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Maximum idle timeout in milliseconds", HFILL }
        },
        { &hf_qmux_tp_initial_max_data,
          { "initial_max_data", "qmux.tp.initial_max_data",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial value for the maximum amount of data that can be sent", HFILL }
        },
        { &hf_qmux_tp_initial_max_stream_data_bidi_local,
          { "initial_max_stream_data_bidi_local", "qmux.tp.initial_max_stream_data_bidi_local",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial flow control limit for locally-initiated bidirectional streams", HFILL }
        },
        { &hf_qmux_tp_initial_max_stream_data_bidi_remote,
          { "initial_max_stream_data_bidi_remote", "qmux.tp.initial_max_stream_data_bidi_remote",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial flow control limit for peer-initiated bidirectional streams", HFILL }
        },
        { &hf_qmux_tp_initial_max_stream_data_uni,
          { "initial_max_stream_data_uni", "qmux.tp.initial_max_stream_data_uni",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial flow control limit for unidirectional streams", HFILL }
        },
        { &hf_qmux_tp_initial_max_streams_bidi,
          { "initial_max_streams_bidi", "qmux.tp.initial_max_streams_bidi",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial maximum number of bidirectional streams", HFILL }
        },
        { &hf_qmux_tp_initial_max_streams_uni,
          { "initial_max_streams_uni", "qmux.tp.initial_max_streams_uni",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Initial maximum number of unidirectional streams", HFILL }
        },
        { &hf_qmux_tp_max_record_size,
          { "max_record_size", "qmux.tp.max_record_size",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Maximum QMux record size", HFILL }
        },

        /* QX_PING */
        { &hf_qmux_ping_sequence,
          { "Sequence Number", "qmux.ping.sequence",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Ping sequence number", HFILL }
        },
    };

    static int *ett[] = {
        &ett_qmux,
        &ett_qmux_record,
        &ett_qmux_ft,
        &ett_qmux_tp_parameter,
    };

    static ei_register_info ei[] = {
        { &ei_qmux_ft_prohibited,
          { "qmux.ft.prohibited", PI_PROTOCOL, PI_WARN,
            "Prohibited frame type in QMux", EXPFILL }
        },
        { &ei_qmux_record_truncated,
          { "qmux.record.truncated", PI_REASSEMBLE, PI_WARN,
            "QMux record extends beyond available data", EXPFILL }
        },
        { &ei_qmux_tp_prohibited,
          { "qmux.tp.prohibited", PI_PROTOCOL, PI_WARN,
            "Transport parameter not permitted in QMux", EXPFILL }
        },
    };

    proto_qmux = proto_register_protocol("QMux", "QMux", "qmux");

    proto_register_field_array(proto_qmux, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_qmux = expert_register_protocol(proto_qmux);
    expert_register_field_array(expert_qmux, ei, array_length(ei));

    qmux_handle = register_dissector("qmux", dissect_qmux, proto_qmux);

    register_init_routine(qmux_init);

    qmux_proto_dissector_table = register_dissector_table("qmux.proto",
        "QMux Application Protocol", proto_qmux,
        FT_STRING, STRING_CASE_SENSITIVE);

    register_follow_stream(proto_qmux, "qmux_follow",
                           qmux_follow_conv_filter, qmux_follow_index_filter,
                           tcp_follow_address_filter, tcp_port_to_display,
                           follow_qmux_tap_listener, get_qmux_connections_count,
                           qmux_get_sub_stream_id);

    qmux_follow_tap = register_tap("qmux_follow");
}

void
proto_reg_handoff_qmux(void)
{
    dissector_add_string("tls.alpn", "h3qx-01", qmux_handle);

    quic_proto_dissector_table = find_dissector_table("quic.proto");
    quic_datagram_proto_dissector_table = find_dissector_table("quic.proto.datagram");
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
