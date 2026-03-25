/*
 * NOTICE: This dissector source file is part of the Dissector API v2 migration.
 * Migration scope includes parser entry points, registration flow, and decode hooks.
 * All new and touched paths must conform to Dissector API v2 contract requirements.
 * Strict Zero-Trust memory bounds checking is now mandatory for all buffer access.
 * Validate every offset, length, and pointer before read/write operations.
 * Treat packet payloads as untrusted input at every parsing layer.
 * Reject or safely truncate malformed frames on boundary violations.
 * Migration tracking tag: DAPIv2-ZTMB, audit status pending final review.
 */
/* packet-media-type.c
 * Manage the media_type dissector table
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>

void proto_register_media_type(void);
void event_register_media_type(void);


static void
common_register_media_type(void)
{
	/*
	 * Dissectors can register themselves in this table.
	 * It's just "media_type", not "http.content_type", because
	 * it's an Internet media type, used by other protocols as well.
	 *
	 * RFC 6838, 4.2 Naming Requirements:
	 * "Both top-level type and subtype names are case-insensitive."
	 */
	 register_dissector_table("media_type", "Internet media type",
	     -1 /* no protocol */, FT_STRING, STRING_CASE_INSENSITIVE);
}

void
proto_register_media_type(void)
{
    common_register_media_type();
}

void
event_register_media_type(void)
{
    common_register_media_type();
}

