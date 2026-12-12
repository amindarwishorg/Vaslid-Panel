/*
 * Vaslid charon helper — a separate executable started by the Vaslid VPN
 * app for IKEv2 PSK + EAP and IKEv1 PSK + XAuth connections (which
 * Android's own VPN API does not offer). It talks to the app only over a
 * local socket (ipc.h); ESP runs in user space (libipsec) on the TUN
 * device the app's VpnService creates. No root, no hidden API.
 *
 *   libvaslidcharon.so SOCKET_NAME
 *
 * Signals: SIGTERM/SIGINT stop (IKE_SA deleted first), SIGUSR1 = the
 * network changed (sockets protected again, roaming).
 *
 * Start-up options adapted from strongSwan's Android frontend
 * (libandroidbridge/charonservice.c):
 * Copyright (C) 2012-2018 Tobias Brunner
 * Copyright (C) 2012 Giuliano Grassi
 * Copyright (C) 2012 Ralf Sager
 * HSR Hochschule fuer Technik Rapperswil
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

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <android/log.h>

#include "vaslid.h"

#include <daemon.h>
#include <ipsec.h>
#include <library.h>

#define LOG_LEVEL 1

extern void (*dbg)(debug_t group, level_t level, char *fmt, ...);

static void dbg_android(debug_t group, level_t level, char *fmt, ...)
{
	va_list args;

	if (level <= LOG_LEVEL)
	{
		char buffer[4096];

		va_start(args, fmt);
		vsnprintf(buffer, sizeof(buffer), fmt, args);
		va_end(args);
		__android_log_print(ANDROID_LOG_INFO, "vaslid-charon", "%s", buffer);
	}
}

static void __attribute__ ((constructor)) register_logger()
{
	dbg = dbg_android;
}

static bool kernel_ipsec_cb(plugin_t *plugin, plugin_feature_t *feature,
							bool reg, void *data)
{
	return kernel_ipsec_register(plugin, feature, reg, data);
}

static void set_options(void)
{
	lib->settings->set_int(lib->settings,
					"charon.plugins.android_log.loglevel", LOG_LEVEL);
	lib->settings->set_int(lib->settings, "charon.retransmit_tries", 3);
	lib->settings->set_double(lib->settings, "charon.retransmit_timeout", 2.0);
	lib->settings->set_double(lib->settings, "charon.retransmit_base", 1.4);
	lib->settings->set_bool(lib->settings, "charon.initiator_only", TRUE);
	lib->settings->set_bool(lib->settings, "charon.make_before_break", FALSE);
	lib->settings->set_bool(lib->settings,
					"charon.close_ike_on_child_failure", TRUE);
	lib->settings->set_bool(lib->settings, "charon.check_current_path", TRUE);
	lib->settings->set_int(lib->settings, "charon.fragment_size", VASLID_MTU);
	lib->settings->set_int(lib->settings, "charon.keep_alive", 45);
	lib->settings->set_int(lib->settings, "charon.keep_alive_dpd_margin", 20);
	/* a source address breaks VpnService.protect() (SO_BINDTODEVICE) */
	lib->settings->set_bool(lib->settings,
					"charon.plugins.socket-default.set_source", FALSE);
	lib->settings->set_bool(lib->settings,
					"charon.plugins.socket-default.use_ipv6", FALSE);
	/* MD4/DES for MSCHAPv2 from the built-in plugins if OpenSSL's legacy
	 * provider is not there */
	lib->settings->set_bool(lib->settings,
					"charon.plugins.openssl.load_legacy", TRUE);
}

/* the app went away (socket closed): stop, never run orphaned */
static void *watchdog(void *arg)
{
	struct pollfd pfd = { .fd = ipc_fd(), .events = POLLRDHUP };

	while (TRUE)
	{
		if (poll(&pfd, 1, -1) < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			break;
		}
		if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))
		{
			break;
		}
	}
	kill(getpid(), SIGTERM);
	return NULL;
}

int main(int argc, char *argv[])
{
	static plugin_feature_t features[] = {
		PLUGIN_CALLBACK(kernel_ipsec_cb, vaslid_kernel_ipsec_create),
			PLUGIN_PROVIDE(CUSTOM, "kernel-ipsec"),
		PLUGIN_CALLBACK(kernel_net_register, vaslid_kernel_net_create),
			PLUGIN_PROVIDE(CUSTOM, "kernel-net"),
				PLUGIN_DEPENDS(CUSTOM, "socket"),
	};
	ipc_msg_t *hello, *cfg;
	sigset_t set;
	pthread_t wd;
	char pid[16];
	int sig;

	if (argc != 2 || !ipc_connect(argv[1]))
	{
		fprintf(stderr, "usage: %s SOCKET_NAME (started by the app)\n", argv[0]);
		return 2;
	}
	/* signals are handled by the main thread only */
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGUSR1);
	pthread_sigmask(SIG_BLOCK, &set, NULL);
	signal(SIGPIPE, SIG_IGN);

	snprintf(pid, sizeof(pid), "%d", getpid());
	hello = ipc_msg_create("hello");
	ipc_msg_add(hello, "pid", pid);
	ipc_msg_add(hello, "version", VERSION);
	ipc_send(hello, -1);
	ipc_msg_destroy(hello);

	cfg = ipc_read();
	if (!cfg)
	{
		return 2;
	}
	pthread_create(&wd, NULL, watchdog, NULL);
	pthread_detach(wd);

	if (!library_init(NULL, "charon"))
	{
		library_deinit();
		vaslid_status("error");
		return 1;
	}
	set_options();
	if (!libipsec_init())
	{
		libipsec_deinit();
		library_deinit();
		vaslid_status("error");
		return 1;
	}
	if (!libcharon_init())
	{
		libcharon_deinit();
		libipsec_deinit();
		library_deinit();
		vaslid_status("error");
		return 1;
	}
	charon->load_loggers(charon);
	lib->plugins->add_static_features(lib->plugins, "vaslid", features,
									  countof(features), TRUE, NULL, NULL);
	DBG1(DBG_DMN, "Starting Vaslid IKE helper (strongSwan " VERSION ")");
	if (!charon->initialize(charon, PLUGINS))
	{
		libcharon_deinit();
		libipsec_deinit();
		library_deinit();
		vaslid_status("error");
		return 1;
	}
	lib->plugins->status(lib->plugins, LEVEL_CTRL);
	charon->start(charon);

	if (!vaslid_service_start(cfg))
	{
		DBG1(DBG_DMN, "invalid configuration from the app");
		vaslid_status("error");
	}
	else
	{
		while (sigwait(&set, &sig) == 0)
		{
			if (sig == SIGUSR1)
			{
				DBG1(DBG_DMN, "network changed: protecting sockets, roaming");
				vaslid_protect_all();
				charon->kernel->roam(charon->kernel, TRUE);
				continue;
			}
			break;
		}
		DBG1(DBG_DMN, "stopping");
		vaslid_service_stop();
	}
	libcharon_deinit();
	libipsec_deinit();
	library_deinit();
	ipc_close();
	return 0;
}
