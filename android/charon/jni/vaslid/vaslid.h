/*
 * Vaslid charon helper.
 *
 * Copyright (C) 2026 Vaslid contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

#ifndef VASLID_H_
#define VASLID_H_

#include <library.h>
#include <kernel/kernel_ipsec.h>
#include <kernel/kernel_net.h>

#include "ipc.h"

#define VASLID_MTU 1400

/* The TUN MTU without a configured one: Android's own IKEv2 client default
 * (Ikev2VpnProfile). With 1400 the ESP-in-UDP packets were 1464 bytes and
 * lost on a path below that without ICMP (real, v1.5.0: TCP stalled after
 * the first 1300 bytes, UDP and ICMP passed). */
#define VASLID_TUN_MTU 1360

/** ask the app to VpnService.protect() the socket */
bool vaslid_protect(int fd);
/** protect every IKE socket again (after a network change) */
void vaslid_protect_all(void);

kernel_ipsec_t *vaslid_kernel_ipsec_create(void);
kernel_net_t *vaslid_kernel_net_create(void);

/** report a state to the app (t=status s=...) */
void vaslid_status(const char *state);

/**
 * Start the connection described by the app's configuration frame:
 *   mode     ikev2-psk-eap | ikev1-xauth-psk
 *   server   IPv4 address (the app resolves names outside the tunnel)
 *   port     IKE port (default 500)
 *   remote_id  the server's identity (empty: %any for IKEv1, the address
 *            for IKEv2)
 *   username, password, psk
 * Takes over cfg. FALSE if the configuration is invalid.
 */
bool vaslid_service_start(ipc_msg_t *cfg);
/** delete the IKE_SA (best effort) and release everything */
void vaslid_service_stop(void);

#endif /** VASLID_H_ */
