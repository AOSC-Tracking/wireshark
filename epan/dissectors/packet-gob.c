/* packet-gob.c
 * Routines for displaying gob streams.
 * gob stream encoding and decoding is described in the Go gob module
 * documentation at: https://pkg.go.dev/encoding/gob/
 *
 * Martin Dubuc <martind1111@gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 */

#include "config.h"
#include <epan/etypes.h>
#include <epan/expert.h>
#include <epan/packet.h>
#include <epan/tfs.h>
#include <epan/dissectors/packet-tcp.h>

#include <string.h>

#include "gob_decode.h"

static int proto_gob;

static dissector_handle_t gob_handle;

static int hf_gob_data_length;
static int hf_gob_type_length;
static int hf_gob_type_id;
static int hf_gob_container_type;
static int hf_gob_common_type;
static int hf_gob_base_type_offset;
static int hf_gob_type_name;
static int hf_gob_interface_name;
static int hf_gob_interface_fragment_length;
static int hf_gob_interface_id;
static int hf_gob_interface_data_length;
static int hf_gob_trailing_type_id;
static int hf_gob_data_type;
static int hf_gob_data_offset;
static int hf_gob_bool;
static int hf_gob_int;
static int hf_gob_uint;
static int hf_gob_float;
static int hf_gob_complex_real;
static int hf_gob_complex_imaginary;
static int hf_gob_byte_slice;
static int hf_gob_string;
static int hf_gob_complex;
static int hf_gob_array_offset;
static int hf_gob_array_elem_type;
static int hf_gob_array_size;
static int hf_gob_slice_elem_type;
static int hf_gob_slice_size;
static int hf_gob_struct_container_type;
static int hf_gob_struct_field_count;
static int hf_gob_struct_field_offset;
static int hf_gob_struct_type_offset;
static int hf_gob_struct_field_type;
static int hf_gob_struct_field_name;
static int hf_gob_struct_field_trailing_type;
static int hf_gob_struct_field_end;
static int hf_gob_struct_field_value;
static int hf_gob_map_key_type;
static int hf_gob_map_offset;
static int hf_gob_map_key;
static int hf_gob_map_value_type;
static int hf_gob_map_value;

static int ett_gob;
static int ett_gob_type_specification;
static int ett_gob_data_item;
static int ett_gob_type_name;
static int ett_gob_array;
static int ett_gob_struct_fields;
static int ett_gob_struct_field;
static int ett_gob_struct_value;
static int ett_gob_complex;
static int ett_gob_map_value;

static expert_field ei_gob_decode_failure;
static expert_field ei_gob_boolean_invalid;
static expert_field ei_gob_container_id_invalid;
static expert_field ei_gob_map_key_not_present;
static expert_field ei_gob_struct_unknown_default_value;

#define CONTAINER_TYPE_ARRAY  1
#define CONTAINER_TYPE_SLICE  2
#define CONTAINER_TYPE_STRUCT 3
#define CONTAINER_TYPE_MAP    4

static const value_string container_type_names[] = {
    { CONTAINER_TYPE_ARRAY, "array" },
    { CONTAINER_TYPE_SLICE, "slice" },
    { CONTAINER_TYPE_STRUCT, "struct" },
    { CONTAINER_TYPE_MAP, "map" },
    { 0, NULL }
};

static const bool DATA_OFFSET = true;
static const bool NO_DATA_OFFSET = false;

typedef struct _gob_proto_data_t {
    bool container_present;
} gob_proto_data_t;

static void add_gob_proto_data(conversation_t *conversation);
static bool dissect_gob_heur(tvbuff_t *tvb, packet_info *pinfo,
                             proto_tree *tree, void *data);
static unsigned gob_get_message_length(packet_info *pinfo _U_, tvbuff_t *tvb,
                                       int offset _U_, void *data _U_);
static int dissect_gob_stream(tvbuff_t *tvb, packet_info *pinfo,
                              proto_tree *tree, void *user_data _U_);
static int dissect_gob(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                       void *data);
static void display_gob_data(gob_decoder_t *decoder, gob_data_t *data,
                             tvbuff_t *tvb, packet_info *pinfo,
                             wmem_stack_t *stack, bool data_offset_present);
static void display_gob_type_definitions(gob_decoder_t *decoder,
                                         tvbuff_t *tvb,
                                         packet_info *pinfo,
                                         proto_tree *tree);
static void display_gob_type_definitions_and_data_item(gob_decoder_t *decoder,
                                                       gob_data_t *data,
                                                       tvbuff_t *tvb,
                                                       packet_info *pinfo,
                                                       proto_tree *tree);

static void
add_gob_proto_data(conversation_t *conversation) {
    gob_proto_data_t *proto_data;

    proto_data = wmem_alloc0(wmem_file_scope(), sizeof(gob_proto_data_t));

    proto_data->container_present = false;

    conversation_add_proto_data(conversation, proto_gob, proto_data);
}

static bool
dissect_gob_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                 void *data) {
    conversation_t *conversation = find_or_create_conversation(pinfo);

    gob_proto_data_t *proto_data =
        conversation_get_proto_data(conversation, proto_gob);

    if (!proto_data) {
        add_gob_proto_data(conversation);
        proto_data =
            conversation_get_proto_data(conversation, proto_gob);
    }

    bool container_present = proto_data->container_present;

    if (!gob_validate(tvb, pinfo->pool, &container_present)) {
        return false;
    }

    int result = dissect_gob_stream(tvb, pinfo, tree, data);

    if (result != 0) {
        if (container_present) {
            proto_data->container_present = true;
	}
    }

    return result != 0;
}

/* Determine PDU length of gob serialized data. */
static unsigned
gob_get_message_length(packet_info *pinfo _U_, tvbuff_t *tvb, int offset _U_,
                       void *data _U_) {
    int status = gob_get_stream_length(tvb);

    if (status < 0) {
        return 0;
    }

    return status;
}

/* This method dissects fully reassembled gob streams. */
static int
dissect_gob_stream(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *user_data _U_) {
    char *type_name = NULL;

    col_append_sep_str(pinfo->cinfo, COL_PROTOCOL, "/", "gob");

    col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, "gob");

    gob_decoder_t decoder;

    int status = gob_decoder_init(&decoder, tvb, pinfo->pool);

    if (status < 0) {
        // Failed decoding.
        return 0;
    }

    gob_data_t *data = gob_decode(&decoder);

    if (!data) {
        // Failed decoding.
        return 0;
    }

    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(&decoder, decoder.type_id, 0);

    type_name =
        (char *)tvb_get_string_enc(decoder.allocator, tvb,
                                   (unsigned)type_encoding->name_offset,
                                   (unsigned)type_encoding->name_length, ENC_UTF_8);

    if (type_name && strlen(type_name) > 0) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, type_name);
    }

    display_gob_type_definitions_and_data_item(&decoder, data, tvb, pinfo, tree);

    return (int)(decoder.data_offset + decoder.data_length);
}

/* Dissect gob stream */
static int
dissect_gob(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    tcp_dissect_pdus(tvb, pinfo, tree, true, 0,
                     gob_get_message_length, dissect_gob_stream, data);

    return tvb_captured_length(tvb);
}

/* Display the protocol tree for the data item of the gob stream. */
static void
// NOLINTNEXTLINE(misc-no-recursion)
display_gob_data(gob_decoder_t *decoder, gob_data_t *data, tvbuff_t *tvb,
                 packet_info *pinfo, wmem_stack_t *stack, bool data_offset_present) {
    proto_tree *gob_tree = (proto_tree *)wmem_stack_peek(stack);
    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(decoder, data->type_id, 0);
    size_t offset = 0;

    if (type_encoding->name_offset == 0 && data_offset_present) {
        uint64_t data_offset;

        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)data->offset,
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset),
                                         &data_offset);

        proto_tree_add_uint64(gob_tree, hf_gob_data_offset, tvb,
                              (int)data->offset, read, data_offset);

        offset++;
    }

    if (gob_data_is_boolean(data)) {
        uint64_t value = gob_data_boolean_value(data);
        proto_item *ti = proto_tree_add_boolean(gob_tree, hf_gob_bool, tvb,
                                                (int)(data->offset + offset),
                                                1, value);

        uint8_t b = tvb_get_uint8(tvb, (unsigned)(data->offset + offset));

        if (b != 0 && b != 1) {
            expert_add_info(pinfo, ti, &ei_gob_boolean_invalid);
        }
    }
    else if (gob_data_is_integer(data)) {
        int64_t value = gob_data_integer_value(data);
        proto_tree_add_int64(gob_tree, hf_gob_int, tvb,
                             (int)(data->offset + offset),
                             (int)(data->length - offset), value);
    }
    else if (gob_data_is_unsigned_integer(data)) {
        int64_t value = gob_data_unsigned_integer_value(data);
        proto_tree_add_uint64(gob_tree, hf_gob_uint, tvb,
                              (int)(data->offset + offset),
                              (int)(data->length - offset), value);
    }
    else if (gob_data_is_float(data)) {
        double value = gob_data_float_value(data);
        proto_tree_add_double(gob_tree, hf_gob_float, tvb,
                              (int)(data->offset + offset),
                              (int)(data->length - offset), value);
    }
    else if (gob_data_is_complex(data)) {
        double real = gob_data_complex_real_value(data);
        double imaginary = gob_data_complex_imaginary_value(data);
        proto_tree *gob_complex_tree =
            proto_tree_add_subtree(gob_tree, tvb, (int)(data->offset + offset),
                                   (int)(data->length - offset), ett_gob_complex,
                                   NULL, "complex");
        proto_tree_add_double(gob_complex_tree, hf_gob_complex_real, tvb,
                              (int)(data->offset + offset),
                              (int)(data->length - offset), real);
        proto_tree_add_double(gob_complex_tree, hf_gob_complex_imaginary, tvb,
                              (int)(data->offset + offset),
                              (int)(data->length - offset), imaginary);
    }
    else if (gob_data_is_string(data)) {
        // gob string starts with the string length, encoded as a gob unsigned
        // integer.
	// We know the offset and length of the string, but a gob string starts
	// with the string length (gob unsigned integer) followed by the
	// string bytes. We know the length of both these values, but we do not
	// know the length of the string length (because it is a variable length
	// gob unsigned integer. In the following code, we read the string
	// length that is found at beginning of the data object, after the
	// offset if present. What is important here is not so much the string
	// length, but how many bytes it occupies. This will allow us to figure
	// out where to start showing the string bytes. The string length length
	// is stored in the "read" variable, The start of the string is at
	// offset data->offset + offset + read. str_len is not used later on
	// because it is same as data->length - offset - read.
        uint64_t str_len;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &str_len);

        if (read >  0) {
            const char *str =
                (char *)tvb_get_string_enc(pinfo->pool, tvb,
                                           (int)(data->offset + offset + read),
                                           (int)(data->length - offset - read),
                                           ENC_UTF_8);
            proto_tree_add_string(gob_tree, hf_gob_string, tvb,
                                  (int)(data->offset + offset),
                                  (int)(data->length - offset), str);
        }
    }
    else if (gob_data_is_byte_slice(data)) {
        // gob byte slice starts with the byte slice length, encoded as a gob
        // unsigned integer.
	// We know the offset and length of the byte slice, but a gob byte
	// slice starts with the byte slice length (gob unsigned integer)
	// followed by the byte slice bytes. We know the length of both these
	// values, but we do not know the length of the byte slice length
	// (because it is a variable length gob unsigned integer. In the
	// following code, we read the byte slice length that is found at
	// beginning of the data object, after the offset if present. What is
	// important here is not so much the byte slice length, but how many
	// bytes it occupies. This will allow us to figure out where to start
	// showing the byte slice bytes. The byte slice length length
	// is stored in the "read" variable, The start of the byte slice is at
	// offset data->offset + offset + read. slice_size is not used later on
	// because it is same as data->length - offset - read.
        uint64_t slice_size;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &slice_size);

        if (read > 0) {
            char *hex_str =
                tvb_bytes_to_str(decoder->allocator, tvb,
                                 (int)(data->offset + offset + read),
                                 (int)(data->length - offset - read));

            proto_tree_add_string(gob_tree, hf_gob_byte_slice, tvb,
                                  (int)(data->offset + offset),
                                  (int)(data->length - offset),
                                  hex_str);
        }
    }
    else if (gob_data_is_map(data)) {
        const gob_data_t *key;
        void *iter = gob_data_iter(data);
        for (key = gob_data_iter_key(iter); ;
             iter = gob_data_iter_next(iter)) {
            if (iter == NULL) {
                break;
            }

            key = gob_data_iter_key(iter);
            if (!key) {
                break;
            }

            const char *key_str = gob_data_string_value(key);

            proto_item *ti =
                proto_tree_add_string(gob_tree, hf_gob_map_key, tvb,
                                      (int)key->offset, (int)key->length,
                                      key_str);
            gob_data_t *value = gob_data_map_get(data, key);

            if (!value) {
                // We fail retrieving the key.
                expert_add_info(pinfo, ti, &ei_gob_map_key_not_present);
                return;
            }

            proto_tree *gob_map_value_tree =
                proto_tree_add_subtree(gob_tree, tvb, (int)value->offset,
                                       (int)value->length, ett_gob_map_value,
                                       NULL, "Value");

            wmem_stack_push(stack, gob_map_value_tree);
            display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
            wmem_stack_pop(stack);
        }
    }
    else if (gob_data_is_struct(data)) { // Struct
        proto_tree *fields_header =
            proto_tree_add_subtree(gob_tree, tvb, (int)data->offset,
                                   (int)data->length, ett_gob_struct_fields,
                                   NULL, "Fields");
        size_t field_count = gob_data_struct_field_count(data);

        // Struct starts with field offset.
        uint64_t field_offset;
        uint64_t next_field_offset = 0;

        for (size_t i = 0; i < field_count; ) {
            if (offset > data->length) {
                break;
            }

            int read =
                tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                             (int)(tvb_captured_length(tvb) -
                                                   data->offset - offset),
                                             &field_offset);

            if (next_field_offset + field_offset > field_count) {
                // Something is wrong in the decoding.
                proto_tree *gob_struct_field_tree =
                    proto_tree_add_subtree_format(fields_header, tvb,
                                                  (int)data->offset,
                                                  (int)data->length,
                                                  ett_gob_struct_field,
                                                  NULL, "Field #%ld", i);

                proto_item *ti =
                    proto_tree_add_item(gob_struct_field_tree,
                                        hf_gob_struct_field_value, tvb,
                                        (int)data->offset, (int)data->length,
                                        ENC_ASCII);

                expert_add_info_format(
                    pinfo, ti, &ei_gob_decode_failure,
                    "Failed to decode field #%zu: Wrong offset %" PRIu64
                    " at offset %zu",
                    i, field_offset, data->offset + offset);

                return;
            }

            // Display all default fields up to field next_field_offset.
            i += field_offset;

            size_t j = i - field_offset + 1;

            if (field_offset == 0) {
                // If this is the last struct field present in the data,
                // then force display of default values for all
                // remaining fields.
                i = field_count;
            }

            for ( ; j < i; j++) {
                const char *def_field_name =
                    gob_decoder_struct_field_name(decoder, data->type_id, j);
                const char *def_type_name =
                    gob_decoder_struct_field_type(decoder, data->type_id, j);
                proto_tree *gob_struct_field_tree;

                gob_data_t *value = gob_data_struct_get(data, j);

                if (!value) {
                    // Failed to determine default field data.
                    gob_struct_field_tree =
                        proto_tree_add_subtree_format(fields_header, tvb,
                                                      (int)data->offset,
                                                      (int)data->length,
                                                      ett_gob_struct_field,
                                                      NULL, "Field #%ld", j);

                   proto_item *ti =
                        proto_tree_add_item(gob_struct_field_tree,
                                            hf_gob_struct_field_value, tvb,
                                            (int)data->offset,
                                            (int)data->length,
                                            ENC_ASCII);

                    expert_add_info(
                        pinfo, ti, &ei_gob_struct_unknown_default_value);

                    return;
                }


                if (def_field_name) {
                    if (def_type_name && strlen(def_type_name) > 0) {
                        gob_struct_field_tree =
                            proto_tree_add_subtree_format(fields_header, tvb,
                                                          (int)value->offset,
                                                          (int)value->length,
                                                          ett_gob_struct_field,
                                                          NULL,
                                                          "Field #%ld (%s: %s)",
                                                          j, def_field_name,
                                                          def_type_name);
                    }
                    else {
                        gob_struct_field_tree =
                            proto_tree_add_subtree_format(fields_header, tvb,
                                                          (int)value->offset,
                                                          (int)value->length,
                                                          ett_gob_struct_field,
                                                          NULL,
                                                          "Field #%ld (%s)", j,
                                                          def_field_name);
                    }
                }
                else {
                    gob_struct_field_tree =
                        proto_tree_add_subtree_format(fields_header, tvb,
                                                      (int)value->offset,
                                                      (int)value->length,
                                                      ett_gob_struct_field,
                                                      NULL,
                                                      "Field #%ld", j);
                }

                wmem_stack_push(stack, gob_struct_field_tree);
                display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
                wmem_stack_pop(stack);
            }

            if (field_offset == 0) {
                // End of struct
                break;
            }

            const char *field_name =
                gob_decoder_struct_field_name(decoder, data->type_id, i);
            const char *type_name =
                gob_decoder_struct_field_type(decoder, data->type_id, i);

            proto_item *ti = proto_tree_add_uint64(fields_header,
                                                   hf_gob_struct_field_offset,
                                                   tvb,
                                                   (int)(data->offset + offset),
                                                   read, field_offset);

            proto_item_append_text(ti, " (Next Field #%zu)", i);

            gob_data_t *value = gob_data_struct_get(data, i);

            if (!value) {
                // Failed to display field value.
                ws_warning("Failed to decode field #%zu value\n",
                           next_field_offset);
                return;
            }

            offset = value->offset - data->offset;

            proto_tree *gob_struct_field_tree;

            gob_struct_field_tree =
                proto_tree_add_subtree_format(fields_header, tvb,
                                              (int)value->offset,
                                              (int)value->length,
                                              ett_gob_struct_field,
                                              NULL, "Field #%ld", i);

            if (field_name) {
                if (type_name && strlen(type_name) > 0) {
                    proto_item_append_text(gob_struct_field_tree, " (%s: %s)", field_name, type_name);
                }
                else {
                    proto_item_append_text(gob_struct_field_tree, " (%s)", field_name);
                }
            }

            wmem_stack_push(stack, gob_struct_field_tree);
            display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
            wmem_stack_pop(stack);

            // Skip value.
            offset += value->length;
        }

	// Display end of struct
        gob_data_t *end_offset = gob_data_struct_get(data, field_count);

        if (end_offset) {
             uint64_t end_field_offset =
                 gob_data_unsigned_integer_value(end_offset);

             if (end_field_offset == 0) {
                 proto_item *ti =
                     proto_tree_add_uint64(fields_header,
                                           hf_gob_struct_field_offset,
                                           tvb, (int)end_offset->offset,
                                           (int)end_offset->length,
                                           end_field_offset);

                proto_item_append_text(ti, " (End)");
             }
        }
    }
    else if (gob_data_is_array(data) || gob_data_is_slice(data)) {
        size_t arr_index;
        gob_data_t *value;
        proto_tree *gob_sub_tree;
        const char *base_type_name;
        int hf_id;

        if (gob_data_is_array(data)) {
            base_type_name = "Array";
            hf_id = hf_gob_array_size;
        }
        else {
            base_type_name = "Slice";
            hf_id = hf_gob_slice_size;
        }

        gob_sub_tree =
            proto_tree_add_subtree(gob_tree, tvb, (int)(data->offset + offset),
                                   (int)data->length, ett_gob_array, NULL,
                                   base_type_name);

        // Display array/slice size.
        uint64_t container_size;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &container_size);

        proto_tree_add_int64(gob_sub_tree, hf_id, tvb,
                             (int)(data->offset + offset), read,
                             container_size);

        wmem_stack_push(stack, gob_sub_tree);
        if  (gob_data_is_array(data)) {
            gob_data_array_foreach(data, arr_index, value) {
                display_gob_data(decoder, value, tvb, pinfo, stack,
                                 NO_DATA_OFFSET);
            }
        }
        else {
            gob_data_slice_foreach(data, arr_index, value) {
                display_gob_data(decoder, value, tvb, pinfo, stack,
                                 NO_DATA_OFFSET);
            }
        }
        wmem_stack_pop(stack);
    }
}

/* Display the protocol tree for the type specification of the gob stream. */
static void
display_gob_type_definitions(gob_decoder_t *decoder,
                             tvbuff_t *tvb,
                             packet_info *pinfo _U_,
                             proto_tree *tree) {
    // Display the type specification header.
    proto_tree *type_specification_header =
        proto_tree_add_subtree(tree, tvb, 0, (int)decoder->data_offset,
                               ett_gob_type_specification, NULL,
                               "Type specification");
    for (void *iter = gob_decoder_type_definition_iter(decoder); iter != NULL;
         iter = gob_decoder_type_definition_iter_next(iter)) {
        int64_t type_id = gob_decoder_type_definition_iter_value(iter);

        gob_type_encoding_t *type_encoding =
            gob_decoder_type_encoding(decoder, type_id, 0);

        const char *type_name;

        if (type_encoding->name_length == 0) {
            int64_t base_type_id;
            if (type_encoding->container_id == GOB_CONTAINER_TYPE_NULL) {
                base_type_id = type_encoding->id;
            }
            else {
                base_type_id =
                    gob_decoder_base_type_from_container_type(
                        type_encoding->container_id);
            }
            type_name = gob_decoder_type_name(decoder, base_type_id, NULL);
        }
        else {
            type_name =
                (const char *)tvb_get_string_enc(
                    decoder->allocator, tvb,
                    (int)type_encoding->name_offset,
                    (int)type_encoding->name_length, ENC_UTF_8);
        }
        proto_tree *sub_tree =
            proto_tree_add_subtree(type_specification_header, tvb,
                                   (int)type_encoding->offset,
                                   (int)type_encoding->length,
                                   ett_gob_type_name,
                                   NULL, (const char*)type_name);

        // Display type length.
        if (type_encoding->interface_name_length == 0) {
            size_t length = type_encoding->length - type_encoding->id_offset +
                type_encoding->offset;
            size_t type_length_length =
                type_encoding->id_offset - type_encoding->offset;

            proto_tree_add_uint64(sub_tree, hf_gob_type_length, tvb,
                                  (int)type_encoding->offset,
                                  (int)type_length_length,
                                  length);
        }

        // Display interface name, if present.
        if (type_encoding->interface_name_length > 0) {
            const char *interface_name =
                (const char *)tvb_get_string_enc(
                    decoder->allocator, tvb,
                    (int)type_encoding->interface_name_offset,
                    (int)(type_encoding->interface_name_length -
                          type_encoding->interface_name_offset +
                          type_encoding->interface_name_length_offset),
                    ENC_UTF_8);

            proto_tree_add_string(
                sub_tree, hf_gob_interface_name, tvb,
                (int)type_encoding->interface_name_length_offset,
                (int)type_encoding->interface_name_length,
                (const char *)interface_name);
        }

        // Display type identifier.
        size_t id_length;
        if (type_encoding->container_id_offset > 0) {
            id_length = type_encoding->container_id_offset -
                type_encoding->id_offset;
        }
        else {
            // If container type is not present, this is a predefined type,
            // which length is always 1.
            id_length = 1;
        }

        proto_tree_add_int64(sub_tree, hf_gob_type_id, tvb,
                             (int)type_encoding->id_offset,
                             (int)id_length, type_encoding->id);

        if (type_encoding->container_id != 0) {
            // Display container type.
            proto_item *ti =
                proto_tree_add_uint(sub_tree, hf_gob_container_type, tvb,
                                    (int)type_encoding->container_id_offset, 1,
                                    (uint32_t)type_encoding->container_id);

            if (type_encoding->container_id > 4) {
                expert_add_info(pinfo, ti, &ei_gob_container_id_invalid);
            }

            // Display commonType.
            size_t common_type_offset = type_encoding->container_id_offset + 1;
            uint8_t common_type = tvb_get_uint8(tvb, (unsigned)common_type_offset);

            proto_tree_add_uint(sub_tree, hf_gob_common_type, tvb,
                                (int)common_type_offset, 1, common_type);

            // Display type name offset.
            size_t offset_offset = type_encoding->container_id_offset + 2;
            uint8_t offset = tvb_get_uint8(tvb, (unsigned)offset_offset);
            bool name_present = false;

            proto_tree_add_uint(sub_tree, hf_gob_base_type_offset, tvb,
                                (int)offset_offset, 1, offset);

            // Display type name.
            if (offset == 1) {
                name_present = true;
                proto_tree_add_string(sub_tree, hf_gob_type_name, tvb,
                                      (int)type_encoding->name_length_offset,
                                      (int)(type_encoding->name_length +
                                            type_encoding->name_offset -
                                            type_encoding->name_length_offset),
                                      (const char *)type_name);
            }

            // Display trailing type identifier offset.
            if (offset == 1) {
                offset_offset =
                    type_encoding->name_offset + type_encoding->name_length;
                offset = tvb_get_uint8(tvb, (unsigned)offset_offset);

                proto_tree_add_uint(sub_tree, hf_gob_base_type_offset,
                                    tvb, (int)offset_offset, 1, offset);
            }

            // Display trailing type identifier.
            if (offset == 1 || (offset == 2 && !name_present)) {
                proto_tree_add_int64(sub_tree, hf_gob_trailing_type_id, tvb,
                                     (int)type_encoding->trailing_id_offset,
                                     (int)(type_encoding->end_type_offset -
                                           type_encoding->trailing_id_offset),
                                     type_encoding->trailing_id);
            }

            // Display end base type.
            uint8_t end_type =
                tvb_get_uint8(tvb, (unsigned)type_encoding->end_type_offset);
            proto_tree_add_uint(sub_tree, hf_gob_base_type_offset, tvb,
                                (int)type_encoding->end_type_offset, 1,
                                end_type);
        }

        uint64_t data_type =
            gob_decoder_base_type_from_container_type(
                type_encoding->container_id);

        if (data_type == GOB_TYPE_STRUCT) {
            uint8_t struct_container_type =
                tvb_get_uint8(tvb,
                              (unsigned)(type_encoding->end_type_offset + 1));

            proto_tree_add_uint(sub_tree, hf_gob_struct_container_type,
                                tvb, (int)(type_encoding->end_type_offset + 1),
                                1, struct_container_type);

            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, 1);
            size_t field_offset = field_type->offset;

            proto_tree_add_uint64(sub_tree, hf_gob_struct_field_count, tvb,
                                  (int)type_encoding->field_count_offset,
                                  (int)(field_offset -
                                        type_encoding->field_count_offset),
                                  type_encoding->field_count);

        }

        proto_tree *fields_header = NULL;

        if (data_type == GOB_TYPE_STRUCT) {
            gob_type_encoding_t *first_field =
                gob_decoder_type_encoding(decoder, type_id, 1);
            gob_type_encoding_t *last_field =
                gob_decoder_type_encoding(decoder, type_id,
                                          type_encoding->field_count);

            fields_header = proto_tree_add_subtree(sub_tree, tvb,
                                                   (int)first_field->offset,
                                                   (int)(last_field->offset +
                                                         last_field->length -
                                                         first_field->offset),
                                                   ett_gob_struct_fields, NULL,
                                                   "Fields");
        }

        size_t i;
        for (i = 1; ; i++) {
            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, i);

            if (!field_type) {
                break;
            }

            const char *field_type_name =
                gob_decoder_type_name(decoder, (int)field_type->id, field_type);

            if ((data_type == GOB_TYPE_ARRAY ||
                 data_type == GOB_TYPE_SLICE) && i == 1) {
                int hf_gob_id;
                uint8_t field_offset =
                    tvb_get_uint8(tvb, (unsigned)field_type->offset);

                proto_tree_add_uint(sub_tree, hf_gob_array_offset,
                                    tvb, (int)field_type->offset, 1,
                                    field_offset);

                if (data_type == GOB_TYPE_ARRAY) {
                    hf_gob_id = hf_gob_array_elem_type;
                }
                else {
                    hf_gob_id = hf_gob_slice_elem_type;
                }

                proto_tree_add_string_format_value(
                    sub_tree, hf_gob_id, tvb,
                    (int)field_type->id_offset,
                    (int)(field_type->length -
                          (field_type->id_offset - field_type->offset)),
                    field_type_name,
                    "%s (%ld)", field_type_name,
                    field_type->id);
            }

            if (data_type == GOB_TYPE_ARRAY && i == 2) {
                uint8_t field_offset =
                    tvb_get_uint8(tvb, (unsigned)field_type->offset);

                proto_tree_add_uint(sub_tree, hf_gob_array_offset,
                                    tvb, (int)field_type->offset, 1, field_offset);

                proto_tree_add_int64(sub_tree, hf_gob_array_size, tvb,
                                     (int)field_type->id_offset,
                                     (int)(field_type->length -
                                           (field_type->id_offset -
                                            field_type->offset)),
                                     field_type->id);
            }

            if (data_type == GOB_TYPE_STRUCT) {
                proto_tree *field_header =
                    proto_tree_add_subtree_format(fields_header,
                                                  tvb, (int)field_type->offset,
                                                  (int)field_type->length,
                                                  ett_gob_struct_field,
                                                  NULL, "Field #%ld", i);

                uint8_t field_offset =
                    tvb_get_uint8(tvb, (unsigned)field_type->offset);

                proto_tree_add_uint(field_header,
                                    hf_gob_struct_type_offset,
                                    tvb, (int)field_type->offset, 1,
                                    field_offset);

                const uint8_t *field_name =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)field_type->name_offset,
                                       (int)field_type->name_length, ENC_UTF_8);

                proto_tree_add_string(field_header, hf_gob_struct_field_name, tvb,
                                      (int)field_type->name_length_offset,
                                      (int)(field_type->name_length +
                                            field_type->name_offset -
                                            field_type->name_length_offset),
                                      (const char *)field_name);

                field_offset =
                    tvb_get_uint8(tvb,
                                  (unsigned)(field_type->name_offset +
                                             field_type->name_length));

                proto_tree_add_uint(field_header, hf_gob_struct_type_offset,
                                    tvb,
                                    (int)(field_type->name_offset +
                                          field_type->name_length),
                                    1, field_offset);

                proto_tree_add_string_format_value(
                    field_header,
                    hf_gob_struct_field_trailing_type,
                    tvb,
                    (int)field_type->trailing_id_offset,
                    (int)(field_type->end_type_offset -
                          field_type->trailing_id_offset),
                    field_type_name,
                    "%s (%ld)", field_type_name, field_type->id);

                if (field_type->end_type_offset > 0) {
                    uint8_t field_end =
                        tvb_get_uint8(decoder->cursor.tvb,
                                      (unsigned)field_type->end_type_offset);
                    proto_tree_add_uint(field_header,
                                        hf_gob_struct_type_offset,
                                        tvb, (int)field_type->end_type_offset,
                                        1, field_end);
                }
            }

            if (data_type == GOB_TYPE_MAP) {
                int hf_gob_id;

                if (i == 1) {
                    hf_gob_id = hf_gob_map_key_type;
                }
                else {
                    hf_gob_id = hf_gob_map_value_type;
                }

                uint8_t field_offset =
                    tvb_get_uint8(tvb, (unsigned)field_type->offset);

                proto_tree_add_uint(sub_tree, hf_gob_map_offset, tvb,
                                    (int)field_type->offset, 1, field_offset);

                proto_tree_add_string_format_value(
                    sub_tree, hf_gob_id, tvb,
                    (int)field_type->id_offset,
                    (int)(field_type->length -
                          (field_type->id_offset - field_type->offset)),
                    field_type_name,
                    "%s (%ld)", field_type_name, field_type->id);
            }
        }

        if (data_type == GOB_TYPE_STRUCT || data_type == GOB_TYPE_MAP ||
            data_type == GOB_TYPE_ARRAY || data_type == GOB_TYPE_SLICE) {
            // Display end of supplemental type information offset.
            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, i - 1);
            int hf_id;

            if (data_type == GOB_TYPE_STRUCT) {
                hf_id = hf_gob_struct_type_offset;
            }
            else if (data_type == GOB_TYPE_MAP) {
                hf_id = hf_gob_map_offset;
            }
            else {
                hf_id = hf_gob_array_offset;
            }

            if (field_type &&
                (type_encoding->offset + type_encoding->length >=
                 field_type->offset + field_type->length)) {
                uint8_t field_offset =
                    tvb_get_uint8(tvb,
                                  (unsigned)(field_type->offset +
                                             field_type->length));

                proto_tree *t =
                    data_type == GOB_TYPE_STRUCT ?
                    fields_header : sub_tree;

                proto_tree_add_uint(t, hf_id, tvb,
                                    (int)(field_type->offset +
                                          field_type->length),
                                    1, field_offset);
            }

            // Display end of struct/map/array offset.
            if (field_type &&
                (type_encoding->offset + type_encoding->length >=
                field_type->offset + field_type->length + 1)) {
                uint8_t field_offset =
                    tvb_get_uint8(tvb,
                                  (unsigned)(field_type->offset +
                                             field_type->length + 1));

                proto_tree_add_uint(sub_tree, hf_id, tvb,
                                    (int)(field_type->offset +
                                          field_type->length + 1),
                                    1, field_offset);
            }
        }

        if (type_encoding->interface_fragment_length_offset > 0) {
            proto_tree_add_uint64(
                sub_tree, hf_gob_interface_fragment_length, tvb,
                (int)type_encoding->interface_fragment_length_offset,
                (int)(type_encoding->interface_id_offset -
                      type_encoding->interface_fragment_length_offset),
                type_encoding->interface_fragment_length);
        }

        if (type_encoding->interface_data_length_offset > 0 &&
            type_encoding->interface_id > 0) {
            proto_tree_add_int64(
                sub_tree, hf_gob_interface_id, tvb,
                (int)type_encoding->interface_id_offset,
                (int)(type_encoding->interface_data_length_offset -
                      type_encoding->interface_id_offset),
                type_encoding->interface_id);
        }

        if (type_encoding->interface_data_length_offset > 0) {
            proto_tree_add_uint64(
                sub_tree, hf_gob_interface_data_length, tvb,
                (int)type_encoding->interface_data_length_offset,
                (int)type_encoding->interface_data_length_length,
                type_encoding->interface_data_length);
        }

        if (type_encoding->container_id == GOB_CONTAINER_TYPE_NULL) {
            // Only possible if a predefined type is used as an interface.
            if (type_encoding->name_offset > 0) {
                uint64_t field_offset;
                int read =
                    tvb_get_gob_unsigned_integer(
                        tvb,
                        (int)type_encoding->name_offset,
                        (int)(tvb_captured_length(tvb) -
                              type_encoding->name_offset),
                        &field_offset);

                proto_tree_add_uint64(sub_tree, hf_gob_data_offset, tvb,
                                      (int)type_encoding->name_offset, read,
                                      field_offset);
            }
        }
    }
}

static void
display_gob_type_definitions_and_data_item(gob_decoder_t *decoder,
                                           gob_data_t *data _U_, tvbuff_t *tvb,
                                           packet_info *pinfo,
                                           proto_tree *tree) {
    proto_tree *gob_tree = NULL;
    proto_item *ti = NULL;
    size_t data_length = decoder->data_offset + decoder->data_length;

    if (tree) {
        ti = proto_tree_add_item(tree, proto_gob, tvb, 0, (int)data_length, ENC_NA);
        gob_tree = proto_item_add_subtree(ti, ett_gob);
        display_gob_type_definitions(decoder, tvb, pinfo, gob_tree);

        gob_type_encoding_t *type_encoding =
            gob_decoder_type_encoding(decoder, decoder->type_id, 0);

        if (type_encoding) {
            if (type_encoding->name_offset != 0) {
                const uint8_t *type_name =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)type_encoding->name_offset,
                                       (int)type_encoding->name_length,
                                       ENC_UTF_8);

                proto_item_append_text(ti, ": %s", type_name);
            }
        }

        // Display the data item header.
        proto_tree *data_item_header_tree =
            proto_tree_add_subtree(gob_tree, tvb, (int)decoder->data_offset,
                                   (int)decoder->data_length,
                                   ett_gob_data_item, NULL, "Data item");

        // Display the data length.
        proto_tree_add_uint64(data_item_header_tree, hf_gob_data_length, tvb,
                              (int)decoder->data_offset,
                              (int)decoder->encoded_data_length_length,
                              decoder->encoded_data_length);

        // Display the type information.
        if (type_encoding) {
            const uint8_t *type_name_str;
            if (type_encoding->name_offset > 0) {
                type_name_str =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)type_encoding->name_offset,
                                       (int)type_encoding->name_length,
                                       ENC_UTF_8);
            }
            else {
                type_name_str =
                    (uint8_t *)gob_decoder_type_name(decoder, decoder->type_id,
                                                     NULL);
            }
            int64_t encoded_type_id;
            size_t type_id_offset = decoder->data_offset +
                decoder->encoded_data_length_length;
            int read =
                tvb_get_gob_integer(tvb, (int)type_id_offset,
                                    (int)(tvb_captured_length(tvb) -
                                          type_id_offset),
                                    &encoded_type_id);

            proto_item *type_id_ti =
                proto_tree_add_int64(data_item_header_tree,
                                     hf_gob_data_type, tvb,
                                     (int)type_id_offset, read,
                                     decoder->type_id);

            if (type_name_str) {
                proto_item_append_text(type_id_ti, " (%s)", type_name_str);
            }
        }

        wmem_stack_t *stack = wmem_stack_new(pinfo->pool);
        wmem_stack_push(stack, data_item_header_tree);
        display_gob_data(decoder, data, tvb, pinfo, stack, DATA_OFFSET);
        wmem_stack_pop(stack);
    }
}

/* Register gob */
void
proto_register_gob(void)
{
    static hf_register_info hf[] = {
        { &hf_gob_data_length,
            { "Data Length", "gob.data.length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_length,
            { "Type Length", "gob.type.length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_id,
            { "Type Identifier", "gob.type.id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_container_type,
            { "Container Type", "gob.container_type",
              FT_UINT8, BASE_DEC,
              VALS(container_type_names), 0x0,
              NULL, HFILL }
        },
        { &hf_gob_common_type,
            { "commonType", "gob.commonType",
              FT_UINT8, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_base_type_offset,
            { "Offset", "gob.base_type.offset",
              FT_UINT8, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_name,
            { "Type Name", "gob.type.name",
              FT_STRING, BASE_NONE,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_name,
            { "Interface Name", "gob.interface.name",
              FT_STRING, BASE_NONE,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_fragment_length,
            { "Interface Fragment Length", "gob.interface.fragment_length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_id,
            { "Interface Identifier", "gob.interface.id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_data_length,
            { "Interface Data Length", "gob.interface.data_length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_trailing_type_id,
            { "Trailing Type Identifier", "gob.trailing_type_id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_data_type,
            { "Type", "gob.type",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_data_offset,
            { "Offset", "gob.data.offset",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_bool,
            { "Boolean", "gob.bool",
              FT_BOOLEAN, 8, NULL, 0x01,
              "gob boolean", HFILL }
        },
        { &hf_gob_int,
            { "Integer", "gob.int",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "gob integer", HFILL }
        },
        { &hf_gob_uint,
            { "Unsigned integer", "gob.uint",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "gob unsigned integer", HFILL }
        },
        { &hf_gob_float,
            { "Float", "gob.float",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "gob float", HFILL }
        },
        { &hf_gob_complex_real,
            { "Real value", "gob.value.complex.real",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "gob complex real value", HFILL }
        },
        { &hf_gob_complex_imaginary,
            { "Imaginary value", "gob.value.complex.imaginary",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "gob complex imaginary value", HFILL }
        },
        { &hf_gob_byte_slice,
            { "Byte slice", "gob.value.byte_slice",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob byte slice", HFILL }
        },
        { &hf_gob_string,
            { "String", "gob.string",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob string", HFILL }
        },
        { &hf_gob_slice_elem_type,
            { "Slice Element Type", "gob.slice.elem.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob Slice Element Type", HFILL }
        },
        { &hf_gob_slice_size,
            { "Slice Size", "gob.slice.size",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "gob Slice Size", HFILL }
        },
        { &hf_gob_complex,
            { "Complex value", "gob.value.complex",
              FT_NONE, BASE_NONE, NULL, 0x00,
              "gob complex value", HFILL }
        },
        { &hf_gob_array_offset,
            { "Offset", "gob.array.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "gob Array Offset", HFILL }
        },
        { &hf_gob_array_elem_type,
            { "Array Element Type", "gob.array.elem.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob Array Element Type", HFILL }
        },
        { &hf_gob_array_size,
            { "Array Size", "gob.array.size",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "gob Array Size", HFILL }
        },
        { &hf_gob_struct_container_type,
            { "struct Container Type", "gob.struct.container_type",
              FT_UINT8, BASE_DEC,
              VALS(container_type_names), 0x0,
              NULL, HFILL }
        },
        { &hf_gob_struct_field_count,
            { "Field Count", "gob.struct.field.count",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "gob struct Field Count", HFILL }
        },
        { &hf_gob_struct_type_offset,
            { "Offset", "gob.struct.type.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "gob struct Offset", HFILL }
        },
        { &hf_gob_struct_field_offset,
            { "Field Offset", "gob.struct.field.offset",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "gob struct Field Offset", HFILL }
        },
        { &hf_gob_struct_field_type,
            { "Type", "gob.struct.field.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob struct Field Type", HFILL }
        },
        { &hf_gob_struct_field_name,
            { "Name", "gob.struct.field.name",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob struct Field Name", HFILL }
        },
        { &hf_gob_struct_field_trailing_type,
            { "Trailing Type", "gob.struct.field.trailing_type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob struct Field Trailing Type", HFILL }
        },
        { &hf_gob_struct_field_end,
            { "Field End", "gob.struct.field.end",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "gob struct Field End", HFILL }
        },
        { &hf_gob_struct_field_value,
            { "Value", "gob.struct.field.value",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob struct Field Value", HFILL }
        },
        { &hf_gob_map_offset,
            { "Offset", "gob.map.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "gob map Offset", HFILL }
        },
        { &hf_gob_map_key_type,
            { "Key Type", "gob.map.key.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob Map Key Type", HFILL }
        },
        { &hf_gob_map_key,
            { "Key", "gob.map.key",
              FT_STRING, BASE_NONE, NULL, 0x00,
              NULL, HFILL }
        },
        { &hf_gob_map_value_type,
            { "Value Type", "gob.map.value.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob Map Value Type", HFILL }
        },
        { &hf_gob_map_value,
            { "Value", "gob.map.value",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "gob Map Value", HFILL }
        }
    };

    /* Setup protocol subtree array */
    static int *ett[] = {
        &ett_gob,
        &ett_gob_type_specification,
        &ett_gob_data_item,
        &ett_gob_type_name,
        &ett_gob_array,
        &ett_gob_struct_fields,
        &ett_gob_struct_field,
        &ett_gob_struct_value,
        &ett_gob_complex,
        &ett_gob_map_value
    };

    static ei_register_info ei[] = {
        {
            &ei_gob_decode_failure,
            { "gob.decode_failure", PI_MALFORMED, PI_ERROR,
              "Decode failure", EXPFILL }
        },
        {
            &ei_gob_container_id_invalid,
            { "gob.container_id_invalid", PI_MALFORMED, PI_ERROR,
              "Invalid container identifier", EXPFILL }
        },
        {
            &ei_gob_boolean_invalid,
            { "gob.boolean_invalid", PI_MALFORMED, PI_ERROR,
              "Invalid boolean value", EXPFILL }
        },
        {
            &ei_gob_map_key_not_present,
            { "gob.map_key_not_present", PI_MALFORMED, PI_ERROR,
              "Map key not present", EXPFILL }
        },
        {
            &ei_gob_struct_unknown_default_value,
            { "gob.struct_unknown_default_value", PI_MALFORMED, PI_ERROR,
              "Unknown default struct field value", EXPFILL }
        }
    };

    proto_gob = proto_register_protocol (
        "gob", /* name        */
        "gob", /* short_name  */
        "gob"  /* filter_name */
        );

    /* Register the protocol name and description. */
    gob_handle = register_dissector("gob", dissect_gob, proto_gob);

    /* Required function calls to register the header fields and subtrees used. */
    proto_register_field_array(proto_gob, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert_gob = expert_register_protocol(proto_gob);
    expert_register_field_array(expert_gob, ei, array_length(ei));
}

void
proto_reg_handoff_gob(void)
{
    heur_dissector_add("tcp", dissect_gob_heur, "gob over TCP", "gob_tcp",
                       proto_gob, HEURISTIC_ENABLE);
    heur_dissector_add("udp", dissect_gob_heur, "gob over UDP", "gob_udp",
                       proto_gob, HEURISTIC_ENABLE);
    dissector_add_for_decode_as("tcp.port", gob_handle);
    dissector_add_for_decode_as("udp.port", gob_handle);
}
