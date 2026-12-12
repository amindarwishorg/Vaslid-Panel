/*
 * Vaslid charon helper — the connection: IKE configuration, credentials,
 * DNS attributes, TUN device from the app, user-space ESP.
 *
 * Adapted from strongSwan's Android frontend (libandroidbridge,
 * backend/android_service.c and backend/android_attr.c):
 * Copyright (C) 2010-2018 Tobias Brunner
 * Copyright (C) 2012 Giuliano Grassi
 * Copyright (C) 2012 Ralf Sager
 * HSR Hochschule fuer Technik Rapperswil
 * Changes (IKEv2 PSK + EAP and IKEv1 PSK + XAuth, configuration and TUN
 * device over IPC instead of JNI):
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

#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>

#include <daemon.h>
#include <ipsec.h>
#include <credentials/sets/mem_cred.h>
#include <processing/jobs/callback_job.h>
#include <threading/rwlock.h>
#include <threading/thread.h>

typedef struct {
	listener_t listener;
	attribute_handler_t attr;
	mem_cred_t *creds;
	ipc_msg_t *cfg;
	ike_sa_t *ike_sa;
	uint32_t ike_id;
	rwlock_t *lock;
	int tunfd;
	bool registered;
} service_t;

static service_t *service;

/* Payload bytes through the TUN device (v1.2.0 app, W-25 statistics):
 * read from it = upload, written to it = download. Counted where the plain
 * packets cross, so rekeyed or new CHILD_SAs neither reset nor double them,
 * and neither ESP overhead nor the app's own requests are included. */
static uint64_t tun_up, tun_down, sent_up = UINT64_MAX, sent_down;
static time_t stats_at;

static void send_stats(bool force)
{
	uint64_t up = __atomic_load_n(&tun_up, __ATOMIC_RELAXED);
	uint64_t down = __atomic_load_n(&tun_down, __ATOMIC_RELAXED);
	time_t now = time_monotonic(NULL);
	char a[24], b[24];
	ipc_msg_t *msg;

	if (!force && (now == stats_at || (up == sent_up && down == sent_down)))
	{	/* at most once a second, and only when something moved */
		return;
	}
	stats_at = now;
	sent_up = up;
	sent_down = down;
	snprintf(a, sizeof(a), "%llu", (unsigned long long)up);
	snprintf(b, sizeof(b), "%llu", (unsigned long long)down);
	msg = ipc_msg_create("stats");
	ipc_msg_add(msg, "up", a);
	ipc_msg_add(msg, "down", b);
	ipc_send(msg, -1);
	ipc_msg_destroy(msg);
}

void vaslid_status(const char *state)
{
	ipc_msg_t *msg = ipc_msg_create("status");

	ipc_msg_add(msg, "s", state);
	ipc_send(msg, -1);
	ipc_msg_destroy(msg);
}

/* ------------------------------------------------------------------------
 * DNS servers: requested from the server, handed to the app with the TUN
 */

METHOD(attribute_handler_t, attr_handle, bool,
	service_t *this, ike_sa_t *ike_sa, configuration_attribute_type_t type,
	chunk_t data)
{
	return type == INTERNAL_IP4_DNS || type == INTERNAL_IP6_DNS;
}

METHOD(attribute_handler_t, attr_release, void,
	service_t *this, ike_sa_t *ike_sa, configuration_attribute_type_t type,
	chunk_t data)
{
}

METHOD(enumerator_t, enumerate_dns4, bool,
	enumerator_t *this, va_list args)
{
	configuration_attribute_type_t *type;
	chunk_t *data;

	VA_ARGS_VGET(args, type, data);
	*type = INTERNAL_IP4_DNS;
	*data = chunk_empty;
	this->venumerate = (void*)return_false;
	return TRUE;
}

METHOD(attribute_handler_t, attr_enumerator, enumerator_t*,
	service_t *this, ike_sa_t *ike_sa, linked_list_t *vips)
{
	enumerator_t *enumerator;

	INIT(enumerator,
		.enumerate = enumerator_enumerate_default,
		.venumerate = _enumerate_dns4,
		.destroy = (void*)free,
	);
	return enumerator;
}

/* ------------------------------------------------------------------------
 * plain packets between the TUN device and libipsec
 */

CALLBACK(send_esp, void,
	void *data, esp_packet_t *packet, bool encap)
{
	charon->sender->send_no_marker(charon->sender, (packet_t*)packet);
}

CALLBACK(deliver_plain, void,
	service_t *this, ip_packet_t *packet)
{
	chunk_t encoding;
	ssize_t len;

	encoding = packet->get_encoding(packet);
	this->lock->read_lock(this->lock);
	if (this->tunfd < 0)
	{
		this->lock->unlock(this->lock);
		packet->destroy(packet);
		return;
	}
	len = write(this->tunfd, encoding.ptr, encoding.len);
	this->lock->unlock(this->lock);
	if (len > 0)
	{
		__atomic_fetch_add(&tun_down, (uint64_t)len, __ATOMIC_RELAXED);
	}
	if (len < 0 || len != encoding.len)
	{
		DBG1(DBG_DMN, "failed to write packet to TUN device: %s",
			 strerror(errno));
	}
	packet->destroy(packet);
}

CALLBACK(receiver_esp_cb, void,
	void *data, packet_t *packet)
{
	esp_packet_t *esp_packet;

	esp_packet = esp_packet_create_from_packet(packet);
	ipsec->processor->queue_inbound(ipsec->processor, esp_packet);
}

static job_requeue_t handle_plain(service_t *this)
{
	ip_packet_t *packet;
	chunk_t raw;
	fd_set set;
	ssize_t len;
	int tunfd;
	bool old;
	timeval_t tv = { .tv_sec = 1 };

	FD_ZERO(&set);
	this->lock->read_lock(this->lock);
	if (this->tunfd < 0)
	{
		this->lock->unlock(this->lock);
		return JOB_REQUEUE_NONE;
	}
	tunfd = this->tunfd;
	FD_SET(tunfd, &set);
	this->lock->unlock(this->lock);

	old = thread_cancelability(TRUE);
	len = select(tunfd + 1, &set, NULL, NULL, &tv);
	thread_cancelability(old);
	if (len < 0)
	{
		if (errno == EBADF || errno == EINTR)
		{
			return JOB_REQUEUE_FAIR;
		}
		DBG1(DBG_DMN, "select on TUN device failed: %s", strerror(errno));
		return JOB_REQUEUE_NONE;
	}
	send_stats(FALSE);
	if (len == 0)
	{
		return JOB_REQUEUE_DIRECT;
	}
	raw = chunk_alloc(VASLID_MTU);
	len = read(tunfd, raw.ptr, raw.len);
	if (len < 0)
	{
		chunk_free(&raw);
		return JOB_REQUEUE_FAIR;
	}
	raw.len = len;
	__atomic_fetch_add(&tun_up, (uint64_t)len, __ATOMIC_RELAXED);
	packet = ip_packet_create(raw);
	if (packet)
	{
		ipsec->processor->queue_outbound(ipsec->processor, packet);
	}
	return JOB_REQUEUE_DIRECT;
}

/* The TUN MTU: the configuration's "mtu" (v1.5.0 panels send one sized to
 * a relay tunnel: the ESP-in-UDP packets must fit it, or large packets are
 * fragmented or, without ICMP, lost), otherwise VASLID_TUN_MTU. */
static int tun_mtu(ipc_msg_t *cfg)
{
	char *m = cfg ? ipc_msg_get(cfg, "mtu") : NULL;
	int v = m ? atoi(m) : 0;

	return (v >= 1280 && v <= VASLID_MTU) ? v : VASLID_TUN_MTU;
}

/* ------------------------------------------------------------------------
 * TUN device: built by the app (VpnService.Builder) from what the IKE_SA
 * and CHILD_SA say, its descriptor passed back
 */

static void add_route(ipc_msg_t *req, host_t *net, uint8_t prefix)
{
	char buf[64];

	if (net->get_family(net) != AF_INET)
	{
		return;
	}
	snprintf(buf, sizeof(buf), "%H/%u", net, prefix);
	ipc_msg_add(req, "route", buf);
}

static bool setup_tun_device(service_t *this, ike_sa_t *ike_sa,
							 child_sa_t *child_sa)
{
	traffic_selector_t *src_ts, *dst_ts;
	configuration_attribute_type_t type;
	enumerator_t *enumerator;
	ipc_msg_t *req, *ans;
	bool handled, vip_found = FALSE;
	chunk_t data;
	host_t *vip, *net, *dns;
	uint8_t prefix;
	char buf[64];
	int tunfd;

	req = ipc_msg_create("tun");
	enumerator = ike_sa->create_virtual_ip_enumerator(ike_sa, TRUE);
	while (enumerator->enumerate(enumerator, &vip))
	{
		if (!vip->is_anyaddr(vip) && vip->get_family(vip) == AF_INET)
		{
			snprintf(buf, sizeof(buf), "%H/32", vip);
			ipc_msg_add(req, "addr", buf);
			vip_found = TRUE;
		}
	}
	enumerator->destroy(enumerator);
	if (!vip_found)
	{
		DBG1(DBG_DMN, "setting up TUN device failed, no virtual IP found");
		ipc_msg_destroy(req);
		return FALSE;
	}
	enumerator = ike_sa->create_attribute_enumerator(ike_sa);
	while (enumerator->enumerate(enumerator, &type, &data, &handled))
	{
		if (type == INTERNAL_IP4_DNS)
		{
			dns = host_create_from_chunk(AF_INET, data, 0);
			if (dns && !dns->is_anyaddr(dns))
			{
				snprintf(buf, sizeof(buf), "%H", dns);
				ipc_msg_add(req, "dns", buf);
			}
			DESTROY_IF(dns);
		}
	}
	enumerator->destroy(enumerator);
	enumerator = child_sa->create_policy_enumerator(child_sa);
	while (enumerator->enumerate(enumerator, &src_ts, &dst_ts))
	{
		dst_ts->to_subnet(dst_ts, &net, &prefix);
		add_route(req, net, prefix);
		net->destroy(net);
	}
	enumerator->destroy(enumerator);
	snprintf(buf, sizeof(buf), "%d", tun_mtu(this->cfg));
	ipc_msg_add(req, "mtu", buf);

	ans = ipc_request(req, -1);
	ipc_msg_destroy(req);
	if (!ans || !streq(ipc_msg_get(ans, "t") ?: "", "ok") || ans->fd < 0)
	{
		ipc_msg_destroy(ans);
		return FALSE;
	}
	tunfd = ans->fd;
	ans->fd = -1;
	ipc_msg_destroy(ans);

	this->lock->write_lock(this->lock);
	if (this->tunfd >= 0)
	{	/* a new device replaces the previous one (re-established SA) */
		close(this->tunfd);
	}
	this->tunfd = tunfd;
	this->lock->unlock(this->lock);
	DBG1(DBG_DMN, "TUN device from the app is set up");

	if (!this->registered)
	{
		this->registered = TRUE;
		charon->receiver->add_esp_cb(charon->receiver, receiver_esp_cb, NULL);
		ipsec->processor->register_inbound(ipsec->processor, deliver_plain, this);
		ipsec->processor->register_outbound(ipsec->processor, send_esp, NULL);
		lib->processor->queue_job(lib->processor,
			(job_t*)callback_job_create((callback_job_cb_t)handle_plain, this,
									NULL, callback_job_cancel_thread));
	}
	return TRUE;
}

static void close_tun_device(service_t *this)
{
	int tunfd;

	this->lock->write_lock(this->lock);
	tunfd = this->tunfd;
	this->tunfd = -1;
	this->lock->unlock(this->lock);
	if (this->registered)
	{
		this->registered = FALSE;
		ipsec->processor->unregister_outbound(ipsec->processor, send_esp);
		ipsec->processor->unregister_inbound(ipsec->processor, deliver_plain);
		charon->receiver->del_esp_cb(charon->receiver, receiver_esp_cb);
	}
	if (tunfd >= 0)
	{
		close(tunfd);
	}
}

/* ------------------------------------------------------------------------
 * bus listener: progress and failures of our IKE_SA
 */

METHOD(listener_t, ike_updown, bool,
	service_t *this, ike_sa_t *ike_sa, bool up)
{
	if (this->ike_sa == ike_sa && !up)
	{	/* only registered while initiating: authentication failed */
		vaslid_status("auth");
		return FALSE;
	}
	return TRUE;
}

METHOD(listener_t, ike_rekey, bool,
	service_t *this, ike_sa_t *old, ike_sa_t *new)
{
	if (this->ike_sa == old)
	{
		this->ike_sa = new;
		this->ike_id = new->get_unique_id(new);
	}
	return TRUE;
}

METHOD(listener_t, ike_reestablish_post, bool,
	service_t *this, ike_sa_t *old, ike_sa_t *new, bool initiated)
{
	if (this->ike_sa == old && initiated)
	{
		this->ike_sa = new;
		this->ike_id = new->get_unique_id(new);
	}
	return TRUE;
}

METHOD(listener_t, child_updown, bool,
	service_t *this, ike_sa_t *ike_sa, child_sa_t *child_sa, bool up)
{
	if (this->ike_sa == ike_sa)
	{
		if (up)
		{
			/* initiation done: later IKE_SA losses are reported as "down" */
			this->listener.ike_updown = NULL;
			if (!setup_tun_device(this, ike_sa, child_sa))
			{
				DBG1(DBG_DMN, "failed to set up the TUN device");
				vaslid_status("error");
				return FALSE;
			}
			vaslid_status("up");
		}
		else
		{
			vaslid_status("down");
		}
	}
	return TRUE;
}

METHOD(listener_t, alert, bool,
	service_t *this, ike_sa_t *ike_sa, alert_t alert, va_list args)
{
	if (this->ike_sa != ike_sa)
	{
		return TRUE;
	}
	switch (alert)
	{
		case ALERT_PEER_ADDR_FAILED:
			vaslid_status("lookup");
			return FALSE;
		case ALERT_PEER_AUTH_FAILED:
			vaslid_status("peer_auth");
			return FALSE;
		case ALERT_LOCAL_AUTH_FAILED:
			vaslid_status("auth");
			return FALSE;
		case ALERT_RETRANSMIT_SEND_TIMEOUT:
		case ALERT_PEER_INIT_UNREACHABLE:
			vaslid_status("unreachable");
			return FALSE;
		default:
			return TRUE;
	}
}

/* ------------------------------------------------------------------------
 * configuration
 */

static void add_psk(service_t *this, const char *psk)
{
	shared_key_t *key;

	key = shared_key_create(SHARED_IKE, chunk_clone(chunk_from_str((char*)psk)));
	/* owner %any: matches every identity (IKEv1 main mode looks the key
	 * up by IP address before identities are known); a key without any
	 * owner is never found when charon asks for one */
	this->creds->add_shared(this->creds, key,
							identification_create_from_string("%any"), NULL);
}

static void add_password(service_t *this, const char *user, const char *pw)
{
	shared_key_t *key;

	key = shared_key_create(SHARED_EAP, chunk_clone(chunk_from_str((char*)pw)));
	this->creds->add_shared(this->creds, key,
							identification_create_from_string((char*)user),
							NULL);
}

/**
 * Trust anchors for a server that authenticates with a certificate: the
 * system's CA certificates (the same set Android trusts for TLS; Let's
 * Encrypt for "acme" cores) and, if given, the core's own CA or self-signed
 * certificate (PEM). User-installed CAs are not trusted here.
 */
static int add_cas(service_t *this, const char *pem)
{
	static const char *dirs[] = {
		"/apex/com.android.conscrypt/cacerts",	/* Android 14+ (updatable) */
		"/system/etc/security/cacerts",
	};
	int i, n = 0;

	for (i = 0; i < countof(dirs) && n == 0; i++)
	{
		DIR *d = opendir(dirs[i]);
		struct dirent *e;
		char path[512];

		if (!d)
		{
			continue;
		}
		while ((e = readdir(d)))
		{
			certificate_t *cert;

			if (e->d_name[0] == '.')
			{
				continue;
			}
			snprintf(path, sizeof(path), "%s/%s", dirs[i], e->d_name);
			cert = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509,
									  BUILD_FROM_FILE, path, BUILD_END);
			if (cert)
			{
				this->creds->add_cert(this->creds, TRUE, cert);
				n++;
			}
		}
		closedir(d);
	}
	if (pem && *pem)
	{
		certificate_t *cert = lib->creds->create(lib->creds, CRED_CERTIFICATE,
							CERT_X509, BUILD_BLOB_PEM,
							chunk_create((u_char*)pem, strlen(pem)), BUILD_END);
		if (cert)
		{
			this->creds->add_cert(this->creds, TRUE, cert);
			n++;
		}
	}
	DBG1(DBG_CFG, "%d trust anchors loaded", n);
	return n;
}

static job_requeue_t initiate(service_t *this)
{
	ipc_msg_t *cfg = this->cfg;
	char *mode, *server, *port, *remote_id, *user, *pw, *psk;
	bool ikev1, cert;
	identification_t *gateway;
	ike_cfg_t *ike_cfg;
	peer_cfg_t *peer_cfg;
	child_cfg_t *child_cfg;
	traffic_selector_t *ts;
	ike_sa_t *ike_sa;
	auth_cfg_t *auth;

	mode = ipc_msg_get(cfg, "mode") ?: "";
	server = ipc_msg_get(cfg, "server");
	port = ipc_msg_get(cfg, "port");
	remote_id = ipc_msg_get(cfg, "remote_id");
	user = ipc_msg_get(cfg, "username");
	pw = ipc_msg_get(cfg, "password");
	psk = ipc_msg_get(cfg, "psk");
	ikev1 = streq(mode, "ikev1-xauth-psk");
	/* IKEv2, the server authenticates with its certificate (identity =
	 * remote_id, which may differ from the address dialed, e.g. a relay) */
	cert = streq(mode, "ikev2-cert-eap");

	ike_cfg_create_t ike = {
		.version = ikev1 ? IKEV1 : IKEV2,
		.local = "",
		.local_port = charon->socket->get_port(charon->socket, FALSE),
		.remote = server,
		.remote_port = port ? atoi(port) : IKEV2_UDP_PORT,
		.no_certreq = !cert,	/* ask for the server's certificate */
		.force_encap = TRUE,
		.fragmentation = FRAGMENTATION_YES,
	};
	peer_cfg_create_t peer = {
		.cert_policy = CERT_NEVER_SEND,
		.unique = UNIQUE_REPLACE,
		.keyingtries = 1,
		.rekey_time = ikev1 ? 0 : 36000,
		.reauth_time = 0,
		.jitter_time = 600,
		.over_time = 1800,
		.dpd = 30,
	};
	child_cfg_create_t child = {
		.lifetime = {
			.time = { .life = 9000, .rekey = 7200, .jitter = 300 },
		},
		.mode = MODE_TUNNEL,
		.dpd_action = ACTION_NONE,
		.close_action = ACTION_NONE,
	};

	ike_cfg = ike_cfg_create(&ike);
	if (ikev1)
	{	/* what the panel's XAuth connections accept (internal/agent) */
		ike_cfg->add_proposal(ike_cfg, proposal_create_from_string(PROTO_IKE,
								"aes256-sha256-modp2048"));
		ike_cfg->add_proposal(ike_cfg, proposal_create_from_string(PROTO_IKE,
								"aes256-sha1-modp2048"));
		ike_cfg->add_proposal(ike_cfg, proposal_create_from_string(PROTO_IKE,
								"aes128-sha1-modp2048"));
	}
	else
	{
		ike_cfg->add_proposal(ike_cfg, proposal_create_default(PROTO_IKE));
		ike_cfg->add_proposal(ike_cfg, proposal_create_default_aead(PROTO_IKE));
	}
	peer_cfg = peer_cfg_create("vaslid", ike_cfg, &peer);
	peer_cfg->add_virtual_ip(peer_cfg, host_create_any(AF_INET));

	if (ikev1)
	{
		/* round 1: pre-shared key, our address as identity */
		auth = auth_cfg_create();
		auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PSK);
		peer_cfg->add_auth_cfg(peer_cfg, auth, TRUE);
		/* round 2: XAuth user name and password */
		auth = auth_cfg_create();
		auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_XAUTH);
		auth->add(auth, AUTH_RULE_XAUTH_IDENTITY,
				  identification_create_from_string(user));
		peer_cfg->add_auth_cfg(peer_cfg, auth, TRUE);
	}
	else
	{
		/* EAP (MSCHAPv2) with the user name as identity */
		auth = auth_cfg_create();
		auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_EAP);
		auth->add(auth, AUTH_RULE_EAP_TYPE, EAP_MSCHAPV2);
		auth->add(auth, AUTH_RULE_IDENTITY,
				  identification_create_from_string(user));
		auth->add(auth, AUTH_RULE_EAP_IDENTITY,
				  identification_create_from_string(user));
		peer_cfg->add_auth_cfg(peer_cfg, auth, TRUE);
	}
	add_password(this, user, pw);
	if (cert)
	{
		if (add_cas(this, ipc_msg_get(cfg, "ca_cert")) == 0)
		{
			vaslid_status("error");
			return JOB_REQUEUE_NONE;
		}
		/* the server authenticates with a certificate for remote_id */
		auth = auth_cfg_create();
		auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PUBKEY);
		auth->add(auth, AUTH_RULE_IDENTITY,
				  identification_create_from_string(remote_id));
		peer_cfg->add_auth_cfg(peer_cfg, auth, FALSE);
		goto child;
	}
	add_psk(this, psk);

	/* the server authenticates with the pre-shared key */
	auth = auth_cfg_create();
	auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PSK);
	gateway = NULL;
	if (remote_id && *remote_id)
	{
		gateway = identification_create_from_string(remote_id);
	}
	if (!gateway)
	{
		gateway = identification_create_from_string(ikev1 ? "%any" : server);
		auth->add(auth, AUTH_RULE_IDENTITY_LOOSE, TRUE);
	}
	auth->add(auth, AUTH_RULE_IDENTITY, gateway);
	peer_cfg->add_auth_cfg(peer_cfg, auth, FALSE);

child:
	child_cfg = child_cfg_create("vaslid", &child);
	if (ikev1)
	{	/* no PFS: one key exchange group for all proposals in IKEv1 */
		child_cfg->add_proposal(child_cfg, proposal_create_from_string(PROTO_ESP,
								"aes256-sha256"));
		child_cfg->add_proposal(child_cfg, proposal_create_from_string(PROTO_ESP,
								"aes256-sha1"));
		child_cfg->add_proposal(child_cfg, proposal_create_from_string(PROTO_ESP,
								"aes128-sha1"));
	}
	else
	{
		child_cfg->add_proposal(child_cfg, proposal_create_from_string(PROTO_ESP,
								"aes256gcm16-aes128gcm16"));
		child_cfg->add_proposal(child_cfg, proposal_create_from_string(PROTO_ESP,
								"aes256-aes128-sha256-sha1"));
	}
	ts = traffic_selector_create_dynamic(0, 0, 65535);
	child_cfg->add_traffic_selector(child_cfg, TRUE, ts);
	ts = traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535);
	child_cfg->add_traffic_selector(child_cfg, FALSE, ts);
	peer_cfg->add_child_cfg(peer_cfg, child_cfg);

	ike_sa = charon->ike_sa_manager->checkout_by_config(charon->ike_sa_manager,
														peer_cfg);
	peer_cfg->destroy(peer_cfg);
	if (!ike_sa)
	{
		vaslid_status("error");
		return JOB_REQUEUE_NONE;
	}
	this->ike_sa = ike_sa;
	this->ike_id = ike_sa->get_unique_id(ike_sa);
	child_cfg->get_ref(child_cfg);
	if (ike_sa->initiate(ike_sa, child_cfg, NULL) != SUCCESS)
	{
		DBG1(DBG_CFG, "failed to initiate tunnel");
		charon->ike_sa_manager->checkin_and_destroy(charon->ike_sa_manager,
													ike_sa);
		vaslid_status("error");
		return JOB_REQUEUE_NONE;
	}
	charon->ike_sa_manager->checkin(charon->ike_sa_manager, ike_sa);
	return JOB_REQUEUE_NONE;
}

static bool valid(ipc_msg_t *cfg)
{
	char *mode = ipc_msg_get(cfg, "mode"), *server = ipc_msg_get(cfg, "server");
	host_t *host;

	char *remote_id = ipc_msg_get(cfg, "remote_id");

	if (!mode || (!streq(mode, "ikev2-psk-eap") && !streq(mode, "ikev1-xauth-psk") &&
				  !streq(mode, "ikev2-cert-eap")))
	{
		return FALSE;
	}
	if (!server || !(host = host_create_from_string(server, 0)))
	{	/* the app resolves the name: only an address here */
		return FALSE;
	}
	host->destroy(host);
	if (streq(mode, "ikev2-cert-eap"))
	{	/* the server's identity is required: it is what the certificate proves */
		return ipc_msg_get(cfg, "username") && ipc_msg_get(cfg, "password") &&
			   remote_id && *remote_id;
	}
	return ipc_msg_get(cfg, "username") && ipc_msg_get(cfg, "password") &&
		   ipc_msg_get(cfg, "psk");
}

bool vaslid_service_start(ipc_msg_t *cfg)
{
	service_t *this;

	if (!valid(cfg))
	{
		ipc_msg_destroy(cfg);
		return FALSE;
	}
	INIT(this,
		.listener = {
			.ike_updown = _ike_updown,
			.ike_rekey = _ike_rekey,
			.ike_reestablish_post = _ike_reestablish_post,
			.child_updown = _child_updown,
			.alert = _alert,
		},
		.attr = {
			.handle = _attr_handle,
			.release = _attr_release,
			.create_attribute_enumerator = _attr_enumerator,
		},
		.creds = mem_cred_create(),
		.cfg = cfg,
		.lock = rwlock_create(RWLOCK_TYPE_DEFAULT),
		.tunfd = -1,
	);
	service = this;
	lib->credmgr->add_set(lib->credmgr, &this->creds->set);
	charon->attributes->add_handler(charon->attributes, &this->attr);
	charon->bus->add_listener(charon->bus, &this->listener);
	lib->processor->queue_job(lib->processor,
		(job_t*)callback_job_create((callback_job_cb_t)initiate, this,
									NULL, NULL));
	return TRUE;
}

void vaslid_service_stop(void)
{
	service_t *this = service;

	if (!this)
	{
		return;
	}
	if (this->ike_id)
	{	/* tell the server (delete notification), wait up to 2 s */
		charon->controller->terminate_ike(charon->controller, this->ike_id,
										  FALSE, controller_cb_empty, NULL,
										  LEVEL_SILENT, 2000);
	}
	charon->bus->remove_listener(charon->bus, &this->listener);
	charon->attributes->remove_handler(charon->attributes, &this->attr);
	lib->credmgr->remove_set(lib->credmgr, &this->creds->set);
	close_tun_device(this);
	this->creds->destroy(this->creds);
	this->lock->destroy(this->lock);
	ipc_msg_destroy(this->cfg);
	free(this);
	service = NULL;
}
