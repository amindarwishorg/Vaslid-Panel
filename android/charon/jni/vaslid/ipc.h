/*
 * Vaslid charon helper — IPC with the Vaslid VPN app.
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

/*
 * One local (abstract namespace) stream socket, opened by the app. A frame
 * is a 4-byte big-endian length and a payload of NUL-terminated key and
 * value strings, alternating. A file descriptor may travel with a frame
 * (SCM_RIGHTS). The helper only writes requests and reads their answers,
 * under one lock, so no reader thread is needed:
 *
 *   helper -> app : t=hello pid=N
 *                   t=protect (+fd)                -> t=ok | t=fail
 *                   t=tun addr=.. dns=.. route=.. mtu=N -> t=ok (+fd) | t=fail
 *                   t=status s=up|down|auth|peer_auth|unreachable|lookup|error
 *                   t=stats up=N down=N  (payload bytes through the TUN
 *                                         since start; at most 1/s, only
 *                                         when changed; no answer)
 *   app -> helper : the configuration frame, once, before anything else
 */

#ifndef VASLID_IPC_H_
#define VASLID_IPC_H_

#include <library.h>
#include <collections/linked_list.h>

typedef struct ipc_msg_t ipc_msg_t;

/** A frame: ordered key/value pairs (keys may repeat, e.g. route). */
struct ipc_msg_t {
	linked_list_t *keys;
	linked_list_t *values;
	/** received file descriptor, -1 if none */
	int fd;
};

ipc_msg_t *ipc_msg_create(const char *type);
void ipc_msg_add(ipc_msg_t *msg, const char *key, const char *value);
/** first value of key, NULL if absent */
char *ipc_msg_get(ipc_msg_t *msg, const char *key);
void ipc_msg_destroy(ipc_msg_t *msg);

/** connect to the app's abstract socket */
bool ipc_connect(const char *name);
/** read one frame (blocking); NULL on EOF or error */
ipc_msg_t *ipc_read(void);
/** send a frame without answer */
bool ipc_send(ipc_msg_t *msg, int fd);
/** send a frame and wait for the answer (serialised); NULL on error */
ipc_msg_t *ipc_request(ipc_msg_t *msg, int fd);
/** file descriptor of the socket (for the hang-up watchdog) */
int ipc_fd(void);
void ipc_close(void);

#endif /** VASLID_IPC_H_ */
