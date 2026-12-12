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

#include "ipc.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <threading/mutex.h>

#define IPC_MAX_FRAME (64 * 1024)

static int sock = -1;
static mutex_t *lock;

ipc_msg_t *ipc_msg_create(const char *type)
{
	ipc_msg_t *msg;

	INIT(msg,
		.keys = linked_list_create(),
		.values = linked_list_create(),
		.fd = -1,
	);
	if (type)
	{
		ipc_msg_add(msg, "t", type);
	}
	return msg;
}

void ipc_msg_add(ipc_msg_t *msg, const char *key, const char *value)
{
	msg->keys->insert_last(msg->keys, strdup(key));
	msg->values->insert_last(msg->values, strdup(value ?: ""));
}

char *ipc_msg_get(ipc_msg_t *msg, const char *key)
{
	enumerator_t *ke, *ve;
	char *k, *v, *found = NULL;

	ke = msg->keys->create_enumerator(msg->keys);
	ve = msg->values->create_enumerator(msg->values);
	while (ke->enumerate(ke, &k) && ve->enumerate(ve, &v))
	{
		if (streq(k, key))
		{
			found = v;
			break;
		}
	}
	ke->destroy(ke);
	ve->destroy(ve);
	return found;
}

void ipc_msg_destroy(ipc_msg_t *msg)
{
	if (msg)
	{
		msg->keys->destroy_function(msg->keys, free);
		/* values may hold secrets (configuration): wipe before freeing */
		while (msg->values->get_count(msg->values))
		{
			char *v;

			msg->values->remove_first(msg->values, (void**)&v);
			memwipe(v, strlen(v));
			free(v);
		}
		msg->values->destroy(msg->values);
		if (msg->fd >= 0)
		{
			close(msg->fd);
		}
		free(msg);
	}
}

bool ipc_connect(const char *name)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	socklen_t len;
	size_t n = strlen(name);

	if (n == 0 || n >= sizeof(addr.sun_path) - 1)
	{
		return FALSE;
	}
	/* abstract namespace: leading NUL, no file system entry */
	memcpy(addr.sun_path + 1, name, n);
	len = offsetof(struct sockaddr_un, sun_path) + 1 + n;
	sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0 || connect(sock, (struct sockaddr*)&addr, len) < 0)
	{
		return FALSE;
	}
	lock = mutex_create(MUTEX_TYPE_DEFAULT);
	return TRUE;
}

int ipc_fd(void)
{
	return sock;
}

void ipc_close(void)
{
	if (sock >= 0)
	{
		close(sock);
		sock = -1;
	}
	DESTROY_IF(lock);
	lock = NULL;
}

static bool write_all(const void *buf, size_t len, int fd)
{
	const char *p = buf;
	bool first = TRUE;

	while (len > 0)
	{
		struct iovec iov = { .iov_base = (void*)p, .iov_len = len };
		union {
			struct cmsghdr align;
			char buf[CMSG_SPACE(sizeof(int))];
		} control;
		struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };
		ssize_t w;

		if (first && fd >= 0)
		{
			struct cmsghdr *cmsg;

			memset(&control, 0, sizeof(control));
			mh.msg_control = control.buf;
			mh.msg_controllen = sizeof(control.buf);
			cmsg = CMSG_FIRSTHDR(&mh);
			cmsg->cmsg_level = SOL_SOCKET;
			cmsg->cmsg_type = SCM_RIGHTS;
			cmsg->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
		}
		w = sendmsg(sock, &mh, MSG_NOSIGNAL);
		if (w < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return FALSE;
		}
		first = FALSE;
		p += w;
		len -= w;
	}
	return TRUE;
}

/* read exactly len bytes; the first chunk may carry a descriptor */
static bool read_all(void *buf, size_t len, int *fd)
{
	char *p = buf;

	while (len > 0)
	{
		struct iovec iov = { .iov_base = p, .iov_len = len };
		union {
			struct cmsghdr align;
			char buf[CMSG_SPACE(sizeof(int) * 4)];
		} control;
		struct msghdr mh = {
			.msg_iov = &iov, .msg_iovlen = 1,
			.msg_control = control.buf, .msg_controllen = sizeof(control.buf),
		};
		struct cmsghdr *cmsg;
		ssize_t r;

		r = recvmsg(sock, &mh, MSG_CMSG_CLOEXEC);
		if (r < 0 && errno == EINTR)
		{
			continue;
		}
		if (r <= 0)
		{
			return FALSE;
		}
		for (cmsg = CMSG_FIRSTHDR(&mh); cmsg; cmsg = CMSG_NXTHDR(&mh, cmsg))
		{
			if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
			{
				int n = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int), i, got;

				for (i = 0; i < n; i++)
				{
					memcpy(&got, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
					if (fd && *fd < 0)
					{
						*fd = got;
					}
					else
					{
						close(got);
					}
				}
			}
		}
		p += r;
		len -= r;
	}
	return TRUE;
}

static ipc_msg_t *read_frame(void)
{
	uint8_t hdr[4];
	uint32_t len;
	char *buf, *pos, *end, *key;
	ipc_msg_t *msg;
	int fd = -1;

	if (!read_all(hdr, sizeof(hdr), &fd))
	{
		goto fail_fd;
	}
	len = (hdr[0] << 24) | (hdr[1] << 16) | (hdr[2] << 8) | hdr[3];
	if (len > IPC_MAX_FRAME)
	{
		goto fail_fd;
	}
	buf = malloc(len + 1);
	if (!read_all(buf, len, &fd))
	{
		free(buf);
		goto fail_fd;
	}
	buf[len] = '\0';
	msg = ipc_msg_create(NULL);
	msg->fd = fd;
	pos = buf;
	end = buf + len;
	while (pos < end)
	{
		key = pos;
		pos += strlen(pos) + 1;
		if (pos > end)
		{
			break;
		}
		ipc_msg_add(msg, key, pos);
		pos += strlen(pos) + 1;
	}
	memwipe(buf, len);
	free(buf);
	return msg;

fail_fd:
	if (fd >= 0)
	{
		close(fd);
	}
	return NULL;
}

static bool write_frame(ipc_msg_t *msg, int fd)
{
	enumerator_t *ke, *ve;
	char *k, *v;
	size_t len = 0, kl, vl;
	uint8_t *buf, *pos;
	bool ok;

	ke = msg->keys->create_enumerator(msg->keys);
	ve = msg->values->create_enumerator(msg->values);
	while (ke->enumerate(ke, &k) && ve->enumerate(ve, &v))
	{
		len += strlen(k) + strlen(v) + 2;
	}
	ke->destroy(ke);
	ve->destroy(ve);
	if (len > IPC_MAX_FRAME)
	{
		return FALSE;
	}
	buf = malloc(len + 4);
	buf[0] = len >> 24; buf[1] = len >> 16; buf[2] = len >> 8; buf[3] = len;
	pos = buf + 4;
	ke = msg->keys->create_enumerator(msg->keys);
	ve = msg->values->create_enumerator(msg->values);
	while (ke->enumerate(ke, &k) && ve->enumerate(ve, &v))
	{
		kl = strlen(k) + 1;
		vl = strlen(v) + 1;
		memcpy(pos, k, kl);
		pos += kl;
		memcpy(pos, v, vl);
		pos += vl;
	}
	ke->destroy(ke);
	ve->destroy(ve);
	ok = write_all(buf, len + 4, fd);
	free(buf);
	return ok;
}

ipc_msg_t *ipc_read(void)
{
	return read_frame();
}

bool ipc_send(ipc_msg_t *msg, int fd)
{
	bool ok;

	if (!lock)
	{
		return FALSE;
	}
	lock->lock(lock);
	ok = write_frame(msg, fd);
	lock->unlock(lock);
	return ok;
}

ipc_msg_t *ipc_request(ipc_msg_t *msg, int fd)
{
	ipc_msg_t *answer = NULL;

	if (!lock)
	{
		return NULL;
	}
	lock->lock(lock);
	if (write_frame(msg, fd))
	{
		answer = read_frame();
	}
	lock->unlock(lock);
	return answer;
}
