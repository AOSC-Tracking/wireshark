/* packet-qmux.h
 * Definitions for QMux (draft-ietf-quic-qmux) dissection
 * Copyright 2026, Lucas Pardue <lucas@lucaspardue.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_QMUX_H__
#define __PACKET_QMUX_H__

/* QMux-specific frame types */
#define QMUX_FT_QX_TRANSPORT_PARAMETERS  UINT64_C(0x3f5153300d0a0d0a)
#define QMUX_FT_QX_PING_REQUEST          UINT64_C(0x348c67529ef8c7bd)
#define QMUX_FT_QX_PING_RESPONSE         UINT64_C(0x348c67529ef8c7be)

/* QMux transport parameter IDs */
#define QMUX_TP_MAX_RECORD_SIZE           UINT64_C(0x0571c59429cd0845)

#endif /* __PACKET_QMUX_H__ */
