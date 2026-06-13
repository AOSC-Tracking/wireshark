/* f5_tls_prescan.h
 *
 * F5 BIG-IP tcpdump --f5 ssl TLS keylog pre-scan support.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __F5_TLS_PRESCAN_H__
#define __F5_TLS_PRESCAN_H__

#include <epan/cfile.h>

#ifdef __cplusplus
extern "C" {
#endif

void cf_prescan_f5_tls_keylog(capture_file *cf);

#ifdef __cplusplus
}
#endif

#endif /* __F5_TLS_PRESCAN_H__ */
