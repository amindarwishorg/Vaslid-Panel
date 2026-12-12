/*
 * Vaslid charon helper — kernel interfaces (user-space ESP, no root).
 *
 * Adapted from strongSwan's Android frontend (libandroidbridge,
 * kernel/android_ipsec.c and kernel/android_net.c):
 * Copyright (C) 2012-2015 Tobias Brunner
 * Copyright (C) 2012 Giuliano Grassi
 * Copyright (C) 2012 Ralf Sager
 * HSR Hochschule fuer Technik Rapperswil
 * Changes (no JNI: sockets are protected by the app over IPC):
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

#include "vaslid.h"
#include "ipc.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include <daemon.h>
#include <ipsec.h>
#include <threading/mutex.h>

/* ------------------------------------------------------------------------
 * socket protection (VpnService.protect() in the app)
 */

static linked_list_t *tracked;
static mutex_t *tracked_lock;

bool vaslid_protect(int fd)
{
	ipc_msg_t *req, *ans;
	bool ok;

	req = ipc_msg_create("protect");
	ans = ipc_request(req, fd);
	ipc_msg_destroy(req);
	ok = ans && streq(ipc_msg_get(ans, "t") ?: "", "ok");
	ipc_msg_destroy(ans);
	if (!ok)
	{
		DBG1(DBG_KNL, "protecting socket %d failed", fd);
	}
	return ok;
}

void vaslid_protect_all(void)
{
	enumerator_t *enumerator;
	void *fd;

	tracked_lock->lock(tracked_lock);
	enumerator = tracked->create_enumerator(tracked);
	while (enumerator->enumerate(enumerator, &fd))
	{
		vaslid_protect((int)(intptr_t)fd);
	}
	enumerator->destroy(enumerator);
	tracked_lock->unlock(tracked_lock);
}

/* ------------------------------------------------------------------------
 * kernel-ipsec: libipsec (ESP in user space, UDP encapsulated)
 */

typedef struct {
	kernel_ipsec_t public;
	ipsec_event_listener_t ipsec_listener;
} private_kernel_ipsec_t;

static void expire(uint8_t protocol, uint32_t spi, host_t *dst, bool hard)
{
	charon->kernel->expire(charon->kernel, protocol, spi, dst, hard);
}

METHOD(kernel_ipsec_t, get_features, kernel_feature_t,
	private_kernel_ipsec_t *this)
{
	return KERNEL_REQUIRE_UDP_ENCAPSULATION | KERNEL_ESP_V3_TFC |
		   KERNEL_SA_USE_TIME;
}

METHOD(kernel_ipsec_t, get_spi, status_t,
	private_kernel_ipsec_t *this, host_t *src, host_t *dst,
	uint8_t protocol, uint32_t *spi)
{
	return ipsec->sas->get_spi(ipsec->sas, src, dst, protocol, spi);
}

METHOD(kernel_ipsec_t, get_cpi, status_t,
	private_kernel_ipsec_t *this, host_t *src, host_t *dst, uint16_t *cpi)
{
	return NOT_SUPPORTED;
}

METHOD(kernel_ipsec_t, add_sa, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_sa_id_t *id,
	kernel_ipsec_add_sa_t *data)
{
	if (!data->encap)
	{
		DBG1(DBG_ESP, "failed to add SAD entry: only UDP encapsulation is "
			 "supported");
		return FAILED;
	}
	return ipsec->sas->add_sa(ipsec->sas, id->src, id->dst, id->spi, id->proto,
					data->reqid, id->mark, data->tfc, data->lifetime,
					data->enc_alg, data->enc_key, data->int_alg, data->int_key,
					data->mode, data->ipcomp, data->cpi, data->initiator,
					data->encap, data->esn, data->inbound, data->update);
}

METHOD(kernel_ipsec_t, update_sa, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_sa_id_t *id,
	kernel_ipsec_update_sa_t *data)
{
	if (!data->new_encap)
	{
		return NOT_SUPPORTED;
	}
	return ipsec->sas->update_sa(ipsec->sas, id->spi, id->proto, data->cpi,
					id->src, id->dst, data->new_src, data->new_dst, data->encap,
					data->new_encap, id->mark);
}

METHOD(kernel_ipsec_t, query_sa, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_sa_id_t *id,
	kernel_ipsec_query_sa_t *data, uint64_t *bytes, uint64_t *packets,
	time_t *time)
{
	return ipsec->sas->query_sa(ipsec->sas, id->src, id->dst, id->spi,
								id->proto, id->mark, bytes, packets, time);
}

METHOD(kernel_ipsec_t, del_sa, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_sa_id_t *id,
	kernel_ipsec_del_sa_t *data)
{
	return ipsec->sas->del_sa(ipsec->sas, id->src, id->dst, id->spi, id->proto,
							  data->cpi, id->mark);
}

METHOD(kernel_ipsec_t, flush_sas, status_t,
	private_kernel_ipsec_t *this)
{
	return ipsec->sas->flush_sas(ipsec->sas);
}

METHOD(kernel_ipsec_t, add_policy, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_policy_id_t *id,
	kernel_ipsec_manage_policy_t *data)
{
	return ipsec->policies->add_policy(ipsec->policies, data->src, data->dst,
									   id->src_ts, id->dst_ts, id->dir,
									   data->type, data->sa, id->mark,
									   data->prio);
}

METHOD(kernel_ipsec_t, query_policy, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_policy_id_t *id,
	kernel_ipsec_query_policy_t *data, time_t *use_time)
{
	return NOT_SUPPORTED;
}

METHOD(kernel_ipsec_t, del_policy, status_t,
	private_kernel_ipsec_t *this, kernel_ipsec_policy_id_t *id,
	kernel_ipsec_manage_policy_t *data)
{
	return ipsec->policies->del_policy(ipsec->policies, data->src, data->dst,
									   id->src_ts, id->dst_ts, id->dir,
									   data->type, data->sa, id->mark,
									   data->prio);
}

METHOD(kernel_ipsec_t, flush_policies, status_t,
	private_kernel_ipsec_t *this)
{
	ipsec->policies->flush_policies(ipsec->policies);
	return SUCCESS;
}

METHOD(kernel_ipsec_t, bypass_socket, bool,
	private_kernel_ipsec_t *this, int fd, int family)
{
	/* the IKE/ESP sockets: protected now and again after a network change */
	tracked_lock->lock(tracked_lock);
	tracked->insert_last(tracked, (void*)(intptr_t)fd);
	tracked_lock->unlock(tracked_lock);
	return vaslid_protect(fd);
}

METHOD(kernel_ipsec_t, enable_udp_decap, bool,
	private_kernel_ipsec_t *this, int fd, int family, uint16_t port)
{
	return NOT_SUPPORTED;
}

METHOD(kernel_ipsec_t, ipsec_destroy, void,
	private_kernel_ipsec_t *this)
{
	ipsec->events->unregister_listener(ipsec->events, &this->ipsec_listener);
	free(this);
}

kernel_ipsec_t *vaslid_kernel_ipsec_create(void)
{
	private_kernel_ipsec_t *this;

	INIT(this,
		.public = {
			.get_features = _get_features,
			.get_spi = _get_spi,
			.get_cpi = _get_cpi,
			.add_sa  = _add_sa,
			.update_sa = _update_sa,
			.query_sa = _query_sa,
			.del_sa = _del_sa,
			.flush_sas = _flush_sas,
			.add_policy = _add_policy,
			.query_policy = _query_policy,
			.del_policy = _del_policy,
			.flush_policies = _flush_policies,
			.bypass_socket = _bypass_socket,
			.enable_udp_decap = _enable_udp_decap,
			.destroy = _ipsec_destroy,
		},
		.ipsec_listener = {
			.expire = expire,
		},
	);
	if (!tracked)
	{
		tracked = linked_list_create();
		tracked_lock = mutex_create(MUTEX_TYPE_RECURSIVE);
	}
	ipsec->events->register_listener(ipsec->events, &this->ipsec_listener);
	return &this->public;
}

/* ------------------------------------------------------------------------
 * kernel-net: source addresses through a protected socket, virtual IPs
 * kept in memory (the TUN device is built by the app)
 */

typedef struct {
	kernel_net_t public;
	mutex_t *mutex;
	linked_list_t *vips;
} private_kernel_net_t;

METHOD(kernel_net_t, get_source_addr, host_t*,
	private_kernel_net_t *this, host_t *dst, host_t *src)
{
	union {
		struct sockaddr sockaddr;
		struct sockaddr_in sin;
		struct sockaddr_in6 sin6;
	} addr = {};
	socklen_t addrlen = *dst->get_sockaddr_len(dst);
	host_t *host = NULL;
	int skt;

	skt = socket(dst->get_family(dst), SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
	if (skt < 0)
	{
		DBG1(DBG_KNL, "failed to create socket to lookup src addresses: %s",
			 strerror(errno));
		return NULL;
	}
	/* outside the VPN, or the TUN address would be found */
	vaslid_protect(skt);
	if (connect(skt, dst->get_sockaddr(dst), addrlen) < 0)
	{
		if (errno != ENETUNREACH)
		{
			DBG1(DBG_KNL, "failed to connect socket: %s", strerror(errno));
		}
	}
	else if (getsockname(skt, &addr.sockaddr, &addrlen) < 0)
	{
		DBG1(DBG_KNL, "failed to determine src address: %s", strerror(errno));
	}
	else
	{
		host = host_create_from_sockaddr((sockaddr_t*)&addr);
	}
	close(skt);
	return host;
}

CALLBACK(vip_equals, bool,
	host_t *vip, va_list args)
{
	host_t *host;

	VA_ARGS_VGET(args, host);
	return host->ip_equals(host, vip);
}

METHOD(kernel_net_t, get_nexthop, host_t*,
	private_kernel_net_t *this, host_t *dest, int prefix, host_t *src,
	char **iface)
{
	return NULL;
}

METHOD(kernel_net_t, get_interface, bool,
	private_kernel_net_t *this, host_t *host, char **name)
{
	if (name)
	{	/* the name does not matter */
		*name = strdup("vaslid");
	}
	return TRUE;
}

METHOD(kernel_net_t, create_address_enumerator, enumerator_t*,
	private_kernel_net_t *this, kernel_address_type_t which)
{
	if (which & ADDR_TYPE_VIRTUAL)
	{
		this->mutex->lock(this->mutex);
		return enumerator_create_cleaner(
					this->vips->create_enumerator(this->vips),
					(void*)this->mutex->unlock, this->mutex);
	}
	return enumerator_create_empty();
}

METHOD(kernel_net_t, add_ip, status_t,
	private_kernel_net_t *this, host_t *virtual_ip, int prefix, char *iface)
{
	this->mutex->lock(this->mutex);
	this->vips->insert_last(this->vips, virtual_ip->clone(virtual_ip));
	this->mutex->unlock(this->mutex);
	return SUCCESS;
}

METHOD(kernel_net_t, del_ip, status_t,
	private_kernel_net_t *this, host_t *virtual_ip, int prefix, bool wait)
{
	host_t *vip;

	this->mutex->lock(this->mutex);
	if (this->vips->find_first(this->vips, vip_equals, (void**)&vip,
							   virtual_ip))
	{
		this->vips->remove(this->vips, vip, NULL);
		vip->destroy(vip);
	}
	this->mutex->unlock(this->mutex);
	return SUCCESS;
}

METHOD(kernel_net_t, add_route, status_t,
	private_kernel_net_t *this, chunk_t dst_net, uint8_t prefixlen,
	host_t *gateway, host_t *src_ip, char *if_name, bool pass)
{
	return NOT_SUPPORTED;
}

METHOD(kernel_net_t, del_route, status_t,
	private_kernel_net_t *this, chunk_t dst_net, uint8_t prefixlen,
	host_t *gateway, host_t *src_ip, char *if_name, bool pass)
{
	return NOT_SUPPORTED;
}

METHOD(kernel_net_t, net_destroy, void,
	private_kernel_net_t *this)
{
	this->mutex->destroy(this->mutex);
	this->vips->destroy_offset(this->vips, offsetof(host_t, destroy));
	free(this);
}

kernel_net_t *vaslid_kernel_net_create(void)
{
	private_kernel_net_t *this;

	INIT(this,
		.public = {
			.get_source_addr = _get_source_addr,
			.get_nexthop = _get_nexthop,
			.get_interface = _get_interface,
			.create_address_enumerator = _create_address_enumerator,
			.add_ip = _add_ip,
			.del_ip = _del_ip,
			.add_route = _add_route,
			.del_route = _del_route,
			.destroy = _net_destroy,
		},
		.mutex = mutex_create(MUTEX_TYPE_DEFAULT),
		.vips = linked_list_create(),
	);
	return &this->public;
}
