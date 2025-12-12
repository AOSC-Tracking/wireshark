/* packet-dn-sniffer.c
 * Routines for DN Sniffer protocol dissection
 * Copyright 2025 DSR Corporation, http://dsr-wireless.com/
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
/* Define the name for the logging domain (try to avoid collisions with existing domains) */
#define WS_LOG_DOMAIN "dn_tap"

/* Global header providing a minimum base set of required macros and APIs */
#include <wireshark.h>

#include <wiretap/wtap.h>   /* Include only as needed */
#include <wsutil/pint.h>

#include <epan/packet.h>   /* Required dissection API header */
#include <epan/expert.h>   /* Include only as needed */

/* Prototypes */
/* (Required to prevent [-Wmissing-prototypes] warnings */
void proto_reg_handoff_dn_tap(void);
void proto_register_dn_tap(void);

/* Initialize the protocol and registered fields */
static int proto_dn_tap;
//static int hf_dn_tap;
static expert_field ei_dn_tap_expert;
static expert_field ei_dn_unknown_tlv;
static expert_field ei_dn_header_status_invalid;

static dissector_handle_t dn_tap_handle;
static dissector_handle_t dect_nr_handle;

static int hf_dn_tap_header;
static int hf_dn_tap_header_version;
static int hf_dn_tap_header_tlvs_length;
static int hf_dn_tap_header_length;

static int hf_dn_tap_header_tlv;
static int hf_dn_tap_header_tlv_type;
static int hf_dn_tap_header_tlv_length;
static int hf_dn_tap_header_tlv_value;

static int hf_dn_tap_header_tlv_data_type;
static int hf_dn_tap_header_tlv_header_status;
static int hf_dn_tap_header_tlv_pcc_rssi2;
static int hf_dn_tap_header_tlv_pcc_snr;
static int hf_dn_tap_header_tlv_pdc_rssi2;
static int hf_dn_tap_header_tlv_pdc_snr;
static int hf_dn_tap_header_tlv_transaction_id;
static int hf_dn_tap_header_tlv_channel;
static int hf_dn_tap_header_tlv_simul_trace_string_number;


/* Initialize the subtree pointers */
static int ett_dn_tap;
static int ett_dn_tap_header;
static int ett_dn_tap_header_tlv;

#define CUSTOM_HEADER_SIZE (8)
#define TLV_LENGTH (8)
#define TLV_NUMBER (8)

#define DN_UNKNOWN_STRING                 "Unknown"

/* A sample #define of the minimum length (in bytes) of the protocol data.
 * If data is received with fewer than this many bytes it is rejected by
 * the current dissector. */
#define dn_tap_MIN_LENGTH (CUSTOM_HEADER_SIZE + TLV_LENGTH * TLV_NUMBER)

#define TLV_TYPE_DATA_TYPE                 (1)
#define TLV_TYPE_HEADER_STATUS             (2)
#define TLV_TYPE_PCC_RSSI2                 (3)
#define TLV_TYPE_PCC_SNR                   (4)
#define TLV_TYPE_PDC_RSSI2                 (5)
#define TLV_TYPE_PDC_SNR                   (6)
#define TLV_TYPE_TRANSACTION_ID            (7)
#define TLV_TYPE_CHANNEL                   (8)
#define TLV_TYPE_SIMUL_TRACE_STRING_NUMBER (9)

static value_string dn_tap_tlv_type_val[] = {
    {TLV_TYPE_DATA_TYPE,                 "Data type"},
    {TLV_TYPE_HEADER_STATUS,             "Header status"},
    {TLV_TYPE_PCC_RSSI2,                 "PCC RSSI2"},
    {TLV_TYPE_PCC_SNR,                   "PCC SNR"},
    {TLV_TYPE_PDC_RSSI2,                 "PDC RSSI2"},
    {TLV_TYPE_PDC_SNR,                   "PDC SNR"},
    {TLV_TYPE_TRANSACTION_ID,            "Transaction ID"},
    {TLV_TYPE_CHANNEL,                   "Channel"},
    {TLV_TYPE_SIMUL_TRACE_STRING_NUMBER, "Simul trace string number"},
    { 0, NULL }
};

#define PHY_LAYER_CONTROL_FIELD_40BIT        (1)
#define PHY_LAYER_CONTROL_FIELD_80BIT        (2)
#define PHY_LAYER_CONTROL_FIELD_40BIT_NO_PDC (3)
#define PHY_LAYER_CONTROL_FIELD_80BIT_NO_PDC (4)
#define PHY_LAYER_CONTROL_FIELD_NO_PCC_PDC   (5)

static value_string dn_tap_tlv_data_type_val[] = {
    {PHY_LAYER_CONTROL_FIELD_40BIT,        "PCC length is 40 bits"},
    {PHY_LAYER_CONTROL_FIELD_80BIT,        "PCC length is 80 bits"},
    {PHY_LAYER_CONTROL_FIELD_40BIT_NO_PDC, "PCC length is 40 bits, PDC bytes is absent due to PDC CRC error"},
    {PHY_LAYER_CONTROL_FIELD_80BIT_NO_PDC, "PCC length is 80 bits, PDC bytes is absent due to PDC CRC error"},
    {PHY_LAYER_CONTROL_FIELD_NO_PCC_PDC,   "PCC CRC error, neither PCC nor PDC bytes are included"},
    { 0, NULL }
};

#define HEADER_STATUS_VALID        (0)
#define HEADER_STATUS_INVALID      (1)
#define HEADER_STATUS_VALID_NO_PDC (2)

static value_string dn_tap_tlv_header_status_val[] = {
    {HEADER_STATUS_VALID,        "Valid, PDC bytes are included in packet"},
    {HEADER_STATUS_INVALID,      "Invalid, PDC bytes are absent"},
    {HEADER_STATUS_VALID_NO_PDC, "Valid, but RX operation ends before PDC reception, PDC bytes are absent"},
    { 0, NULL }
};



/*
 * Convert RSSI2 code to string.
 *
 *@param buf output string
 *@param value RSSI2 code
*/
static void
rssi2_hex2dbm(char *buf, int16_t value)
{
    /*
       Values are in dBm with 0.5 dBm resolution (Q14.1).
       For example, -87 is -43.5 dbm,  -84 is -42,0 dbm.
    */
    snprintf(buf, ITEM_LABEL_LENGTH, "%i.%i dBm", value/2, abs(value)%2 * 5);
}

/*
 * Convert SNR code to string.
 *
 *@param buf output string
 *@param value SNR code
*/
static void
snr_hex2dbm(char *buf, int16_t value)
{
    /* Values are dB values with 0.25 dB resolution (Q13.2) */
    snprintf(buf, ITEM_LABEL_LENGTH, "%i.%i dB", value/4, abs(value)%4 * 25);
}


/*
 * TLV parser.
 *
 *@param parent_tree parrent tree pointer
 *@param tvb pointer to buffer containing raw packet.
 *@param offset into the tvb to begin dissection
 *@param[out] data_type Indicates the length of PCC bytes and presence of PDC data
 *@return tlv length.
*/
static int process_tlv(proto_tree *parent_tree, tvbuff_t *tvb, packet_info *pinfo, unsigned offset, int *data_type)
{
    int ret = 0;
    proto_item *ti;
    proto_tree *tree;

    ti = proto_tree_add_item(parent_tree, hf_dn_tap_header_tlv, tvb, offset, TLV_LENGTH, ENC_NA);
    tree = proto_item_add_subtree(ti, ett_dn_tap_header_tlv);

    uint16_t type = tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(tree, hf_dn_tap_header_tlv_type, tvb, offset, 2, ENC_LITTLE_ENDIAN);
    offset += 2;

    uint16_t length = tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(tree, hf_dn_tap_header_tlv_length, tvb, offset, 2, ENC_LITTLE_ENDIAN);
    offset += 2;

    proto_item_set_text(ti, "%s", val_to_str_const(type, dn_tap_tlv_type_val, DN_UNKNOWN_STRING));

    switch(type) {
        case TLV_TYPE_DATA_TYPE: {
            uint32_t tlv_data_type;

            *data_type = tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN);
            proto_tree_add_item_ret_uint(tree, hf_dn_tap_header_tlv_data_type, tvb, offset, 2, ENC_LITTLE_ENDIAN, &tlv_data_type);
            proto_item_append_text(ti, ": %s", val_to_str_const(tlv_data_type, dn_tap_tlv_data_type_val, DN_UNKNOWN_STRING));
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_HEADER_STATUS: {
            uint32_t status;

            proto_tree_add_item_ret_uint(tree, hf_dn_tap_header_tlv_header_status, tvb, offset, 2, ENC_LITTLE_ENDIAN, &status);
            proto_item_append_text(ti, ": %s", val_to_str_const(status, dn_tap_tlv_header_status_val, "Failed"));
            offset += 2;
            ret = TLV_LENGTH;
            if (status != HEADER_STATUS_VALID) {
                expert_add_info(pinfo, ti, &ei_dn_header_status_invalid);
            }
            break;
        }

        case TLV_TYPE_PCC_RSSI2: {
            int32_t pcc_rssi2;
            char buf[ITEM_LABEL_LENGTH] = {0};

            proto_tree_add_item_ret_int(tree, hf_dn_tap_header_tlv_pcc_rssi2, tvb, offset, 2, ENC_LITTLE_ENDIAN, &pcc_rssi2);
            rssi2_hex2dbm(buf, (int16_t) pcc_rssi2);
            proto_item_append_text(ti, ": %s", buf);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_PCC_SNR: {
            int32_t pcc_snr;
            char buf[ITEM_LABEL_LENGTH] = {0};

            proto_tree_add_item_ret_int(tree, hf_dn_tap_header_tlv_pcc_snr, tvb, offset, 2, ENC_LITTLE_ENDIAN, &pcc_snr);
            snr_hex2dbm(buf, (int16_t) pcc_snr);
            proto_item_append_text(ti, ": %s", buf);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_PDC_RSSI2: {
            int32_t pdc_rssi2;
            char buf[ITEM_LABEL_LENGTH] = {0};

            proto_tree_add_item_ret_int(tree, hf_dn_tap_header_tlv_pdc_rssi2, tvb, offset, 2, ENC_LITTLE_ENDIAN, &pdc_rssi2);
            rssi2_hex2dbm(buf, (int16_t) pdc_rssi2);
            proto_item_append_text(ti, ": %s", buf);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_PDC_SNR: {
            int32_t pdc_snr;
            char buf[ITEM_LABEL_LENGTH] = {0};

            proto_tree_add_item_ret_int(tree, hf_dn_tap_header_tlv_pdc_snr, tvb, offset, 2, ENC_LITTLE_ENDIAN, &pdc_snr);
            snr_hex2dbm(buf, (int16_t) pdc_snr);
            proto_item_append_text(ti, ": %s", buf);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_TRANSACTION_ID: {
            uint32_t transaction_id;

            proto_tree_add_item_ret_uint(tree, hf_dn_tap_header_tlv_transaction_id, tvb, offset, 2, ENC_LITTLE_ENDIAN, &transaction_id);
            proto_item_append_text(ti, ": %u", transaction_id);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_CHANNEL: {
            uint32_t channel;

            proto_tree_add_item_ret_uint(tree, hf_dn_tap_header_tlv_channel, tvb, offset, 2, ENC_LITTLE_ENDIAN, &channel);
            proto_item_append_text(ti, ": %u", channel);
            offset += 2;
            ret = TLV_LENGTH;
            break;
        }

        case TLV_TYPE_SIMUL_TRACE_STRING_NUMBER: {
            uint32_t num;

            proto_tree_add_item_ret_uint(tree, hf_dn_tap_header_tlv_simul_trace_string_number, tvb, offset, 2, ENC_LITTLE_ENDIAN, &num);
            proto_item_append_text(ti, ": %u", num);
            offset += 4;
            ret = TLV_LENGTH;
            break;
        }

        default:
            /* Unknown TLV */
            proto_tree_add_item(tree, hf_dn_tap_header_tlv_value, tvb, offset, length, ENC_NA);
            offset += length;
            ret = 2 + 2 + ((length < 4) ? 4 : length);
            expert_add_info(pinfo, ti, &ei_dn_unknown_tlv);
            break;
    }

    return ret;
}

/*
 * Custom header parser.
 *
 *@param parent_tree parrent tree pointer
 *@param tvb pointer to buffer containing raw packet.
 *@param offset into the tvb to begin dissection
 *@param[out] tlvs_length TLV chain length (bytes)
 *@return custom header length.
*/
static int process_custom_header(proto_tree *parent_tree, tvbuff_t *tvb, unsigned offset, unsigned *tlvs_length)
{
    int ret = CUSTOM_HEADER_SIZE;

    proto_item *ti = proto_tree_add_item(parent_tree, hf_dn_tap_header, tvb, offset, CUSTOM_HEADER_SIZE, ENC_NA);
    proto_tree *tree = proto_item_add_subtree(ti, ett_dn_tap_header);

    proto_tree_add_item(tree, hf_dn_tap_header_version, tvb, offset, 1, ENC_NA);
    offset += 1;

    /* 1 byte reserved */
    offset += 1;

    if (tlvs_length != NULL) {
        *tlvs_length = tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN);
    }
    proto_tree_add_item(tree, hf_dn_tap_header_tlvs_length, tvb, offset, 2, ENC_LITTLE_ENDIAN);
    offset += 2;

    proto_tree_add_item(tree, hf_dn_tap_header_length, tvb, offset, 2, ENC_LITTLE_ENDIAN);
    offset += 2;

    /* 2 byte reserved */

    return ret;
}

/* Code to actually dissect the packets */
static int
dissect_dn_tap(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
               void *data _U_)
{
    /* Set up structures needed to add the protocol subtree and manage it */
    proto_item *ti;
    proto_tree *dn_tap_tree;

    unsigned offset = 0;
    unsigned tlvs_length = 0;

    /* Check that the packet is long enough for it to belong to us. */
    if (tvb_reported_length(tvb) < dn_tap_MIN_LENGTH)
        return 0;

    /* Check that there's enough data present to run the heuristics. If there
     * isn't, reject the packet; it will probably be dissected as data and if
     * the user wants it dissected despite it being short they can use the
     * "Decode-As" functionality. If your heuristic needs to look very deep into
     * the packet you may not want to require *all* data to be present, but you
     * should ensure that the heuristic does not access beyond the captured
     * length of the packet regardless. */
    if (tvb_captured_length(tvb) < 1)
        return 0;

    /*** PROTOCOL TREE ***/

    /* Now we will create a sub-tree for our protocol and start adding fields
     * to display under that sub-tree. Most of the time the only functions you
     * will need are proto_tree_add_item() and proto_item_add_subtree().
     *
     * NOTE: The offset and length values in the call to proto_tree_add_item()
     * define what data bytes to highlight in the hex display window when the
     * line in the protocol tree display corresponding to that item is selected.
     *
     * Supplying a length of -1 tells Wireshark to highlight all data from the
     * offset to the end of the packet.
     */

    /* create display subtree for the protocol */
    ti = proto_tree_add_item(tree, proto_dn_tap, tvb, 0, -1, ENC_NA);

    dn_tap_tree = proto_item_add_subtree(ti, ett_dn_tap);

    offset += process_custom_header(dn_tap_tree, tvb, offset, &tlvs_length);
    proto_item_set_len(ti, CUSTOM_HEADER_SIZE + tlvs_length);

    unsigned tlvs_end = offset + tlvs_length;
    int data_type = PHY_LAYER_CONTROL_FIELD_40BIT;

    while (offset < tlvs_end) {
        offset += process_tlv(dn_tap_tree, tvb, pinfo, offset, &data_type);
    }

    if (data_type != PHY_LAYER_CONTROL_FIELD_NO_PCC_PDC
        && dect_nr_handle != NULL)
    {
        int pcc_size = 40;

        if (data_type == PHY_LAYER_CONTROL_FIELD_80BIT
            || data_type == PHY_LAYER_CONTROL_FIELD_80BIT_NO_PDC) {
            pcc_size = 80;
        }

        tvbuff_t *dect_nr_tvb = tvb_new_subset_remaining(tvb, offset);
        offset += call_dissector_with_data(dect_nr_handle, dect_nr_tvb, pinfo, tree, GUINT_TO_POINTER(pcc_size));
    }

    /* Return the amount of data this dissector was able to dissect (which may
     * or may not be the total captured packet as we return here). */
    return tvb_captured_length(tvb);
}

/* Register the protocol with Wireshark.
 *
 * This format is required because a script is used to build the C function that
 * calls all the protocol registration.
 */
void
proto_register_dn_tap(void)
{
    module_t        *dn_tap_module;
    expert_module_t *expert_dn_tap;

    /* Setup list of header fields  See Section 1.5 of README.dissector for
     * details. */
    static hf_register_info hf[] = {
        { &hf_dn_tap_header,             { "Header",      "dn_tap",             FT_NONE, BASE_NONE, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_version,     { "Version",     "dn_tap.version",     FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlvs_length, { "TLVs Length", "dn_tap.tlvs_length", FT_UINT16, BASE_DEC, NULL, 0x00, NULL, HFILL}},
        { &hf_dn_tap_header_length,      { "Length",      "dn_tap.length",      FT_UINT16, BASE_DEC, NULL, 0x00, NULL, HFILL}},

        { &hf_dn_tap_header_tlv,        { "TLV element",  "dn_tap.tlv_element",        FT_NONE, BASE_NONE, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_type,   { "Type",         "dn_tap.tlv_element.type",   FT_UINT16, BASE_DEC, VALS(dn_tap_tlv_type_val), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_length, { "Length",       "dn_tap.tlv_element.length", FT_UINT16, BASE_DEC, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_value,  { "Value",        "dn_tap.tlv_element.value",  FT_BYTES, SEP_SPACE, NULL, 0x00, NULL, HFILL }},

        { &hf_dn_tap_header_tlv_data_type,                 {"Data type",                 "dn_tap.tlv_element.data_type",                 FT_UINT16, BASE_NONE, VALS(dn_tap_tlv_data_type_val), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_header_status,             {"Header status",             "dn_tap.tlv_element.header_status",             FT_UINT16, BASE_NONE, VALS(dn_tap_tlv_header_status_val), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_pcc_rssi2,                 {"PCC RSSI2",                 "dn_tap.tlv_element.pcc_rssi2",                 FT_INT16, BASE_CUSTOM, CF_FUNC(rssi2_hex2dbm), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_pcc_snr,                   {"PCC SNR",                   "dn_tap.tlv_element.pcc_snr",                   FT_INT16, BASE_CUSTOM, CF_FUNC(snr_hex2dbm), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_pdc_rssi2,                 {"PDC RSSI2",                 "dn_tap.tlv_element.pdc_rssi2",                 FT_INT16, BASE_CUSTOM, CF_FUNC(rssi2_hex2dbm), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_pdc_snr,                   {"PDC SNR",                   "dn_tap.tlv_element.pdc_snr",                   FT_INT16, BASE_CUSTOM, CF_FUNC(snr_hex2dbm), 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_transaction_id,            {"Transaction ID",            "dn_tap.tlv_element.transaction_id",            FT_UINT16, BASE_DEC, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_channel,                   {"Channel",                   "dn_tap.tlv_element.channel",                   FT_UINT16, BASE_DEC, NULL, 0x00, NULL, HFILL }},
        { &hf_dn_tap_header_tlv_simul_trace_string_number, {"Simul trace string number", "dn_tap.tlv_element.simul_trace_string_number", FT_UINT32, BASE_DEC, NULL, 0x00, NULL, HFILL }},
    };

    /* Setup protocol subtree array */
    static int *ett[] = {
        &ett_dn_tap
    };

    /* Setup protocol expert items */
    static ei_register_info ei[] = {
        { &ei_dn_tap_expert,
          { "dn_tap.expert", PI_PROTOCOL, PI_ERROR,
            "EXPERTDESCR", EXPFILL }
        },
        { &ei_dn_unknown_tlv, { "dn_tap.unknown_tlv", PI_UNDECODED, PI_WARN, "Unknown TLV", EXPFILL }},
        { &ei_dn_header_status_invalid, { "dn_tap.invalid_header_status", PI_RESPONSE_CODE, PI_NOTE, "Invalid header status", EXPFILL }},
    };

    /* Register the protocol name and description */
    proto_dn_tap = proto_register_protocol("DECT NR+ TAP header", "DECT NR+ TAP", "dect_nr_tap");

    /* Required function calls to register the header fields and subtrees */
    proto_register_field_array(proto_dn_tap, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    /* Required function calls to register expert items */
    expert_dn_tap = expert_register_protocol(proto_dn_tap);
    expert_register_field_array(expert_dn_tap, ei, array_length(ei));

    /* Use register_dissector() here so that the dissector can be
     * found by name by other protocols, by Lua, by Export PDU,
     * by custom User DLT dissection, etc. Some protocols may require
     * multiple uniquely named dissectors that behave differently
     * depending on the caller, e.g. over TCP directly vs over TLS.
     */
    dn_tap_handle = register_dissector("dn_tap", dissect_dn_tap, proto_dn_tap);

    /* Register a preferences module (see section 2.6 of README.dissector
     * for more details). Registration of a prefs callback is not required
     * if there are no preferences that affect protocol registration (an example
     * of a preference that would affect registration is a port preference).
     * If the prefs callback is not needed, use NULL instead of
     * proto_reg_handoff_dn_tap in the following.
     */
    dn_tap_module = prefs_register_protocol(proto_dn_tap, proto_reg_handoff_dn_tap);

    /* Register a preferences module under the preferences subtree.
     * Only use this function instead of prefs_register_protocol (above) if you
     * want to group preferences of several protocols under one preferences
     * subtree.
     *
     * Argument subtree identifies grouping tree node name, several subnodes can
     * be specified using slash '/' (e.g. "OSI/X.500" - protocol preferences
     * will be accessible under Protocols->OSI->X.500-><PROTOSHORTNAME>
     * preferences node.
     */
    // dn_tap_module = prefs_register_protocol_subtree("DECT NR+ TAP header", proto_dn_tap, proto_reg_handoff_dn_tap);

    (void) dn_tap_module;
}

/* If this dissector uses sub-dissector registration add a registration routine.
 * This exact format is required because a script is used to find these
 * routines and create the code that calls these routines.
 *
 * If this function is registered as a prefs callback (see
 * prefs_register_protocol above) this function is also called by Wireshark's
 * preferences manager whenever "Apply" or "OK" are pressed. In that case, it
 * should accommodate being called more than once by use of the static
 * 'initialized' variable included below.
 *
 * This form of the reg_handoff function is used if you perform registration
 * functions which are dependent upon prefs. See below this function for a
 * simpler form which can be used if there are no prefs-dependent registration
 * functions.
 */
void
proto_reg_handoff_dn_tap(void)
{
    static bool initialized = false;

    if (!initialized) {
        /* FIXME: WTAP_ENCAP_ code */
        //dissector_add_uint("wtap_encap", WTAP_ENCAP_USER0, dn_tap_handle);
        dissector_add_uint("wtap_encap", WTAP_ENCAP_DECT_NR_TAP, dn_tap_handle);

        initialized = true;
    }

    dect_nr_handle = find_dissector_add_dependency("dect_nr", proto_dn_tap);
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
