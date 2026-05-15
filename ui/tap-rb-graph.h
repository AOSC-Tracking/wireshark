/** @file
 *
 * LTE/NR Radio Bearers graph info
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __TAP_RB_GRAPH_H__
#define __TAP_RB_GRAPH_H__

#include <epan/epan.h>
#include <epan/packet.h>
#include <cfile.h>
#include <epan/dissectors/packet-rrc.h>
#include <epan/dissectors/packet-nr-rrc.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

struct rb_segment {
    struct rb_segment *next;
    uint32_t        num;  /* framenum */
    time_t          rel_secs;
    uint32_t        rel_usecs;

    uint8_t         lcid;
    uint8_t         is_drb;
    uint8_t         rbid;
    uint8_t         rlcMode;
};

struct rb_graph {
    struct rb_graph *next;
    /* List of segments to show */
    struct rb_segment *segments;
    struct rb_segment *last_segment;

    uint8_t         lcid;
    uint8_t         is_drb;
    /* Additional bearer identification information */
    uint8_t         rbid;
    uint16_t        ueid;
    uint32_t        fnum;  /* framenum */
    radio_tech_t    tech;

    bool            is_released;
    bool            is_srb0;
};

struct rb_plot {
    /* List of graphs to show */
    struct rb_graph *graphs;
    struct rb_graph *last_graph;
    bool            srb0_started;
};

bool rrc_plot_graph_list_get(capture_file *cf, struct rb_plot *plt,
                                    char **err_string);
void rrc_plot_graph_list_free(struct rb_plot * p);

#ifdef __cplusplus
}
#endif /* __cplusplus */


#endif /* __TAP_RB_GRAPH_H__ */
