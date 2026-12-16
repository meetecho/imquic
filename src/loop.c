/*! \file   loop.c
 * \author Lorenzo Miniero <lorenzo@meetecho.com>
 * \copyright MIT License
 * \brief  Event loop
 * \details Implementation of an event loop to be used in the imquic
 * library internals, mostly for networking and the dispatching of some
 * events.
 *
 * \todo At the moment, a single event loop is created a startup that
 * all connections share. Besides, the events that can be dispatched
 * are defined in a suboptimal way that will need to be fixed.
 *
 * \ingroup Core
 */

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "internal/loop.h"
#include "internal/network.h"
#include "internal/quic.h"
#include "internal/network.h"
#include "internal/connection.h"
#include "imquic/debug.h"

/* Resources */
static GHashTable *loops = NULL;
static imquic_mutex loop_mutex = IMQUIC_MUTEX_INITIALIZER;
static const char *loop_default = "imquic-loop";

void imquic_loop_init(void) {
	loops = g_hash_table_new_full(g_str_hash, g_str_equal,
		(GDestroyNotify)g_free, (GDestroyNotify)imquic_loop_destroy);
	(void)imquic_loop_create(loop_default);
}

void imquic_loop_deinit(void) {
	imquic_mutex_lock(&loop_mutex);
	if(loops != NULL)
		g_hash_table_unref(loops);
	loops = NULL;
	imquic_mutex_unlock(&loop_mutex);
}

static void *imquic_loop_thread(void *data) {
	imquic_loop *loop = (imquic_loop *)data;
	IMQUIC_LOG(IMQUIC_LOG_VERB, "Joining event loop thread '%s'...\n", loop->name);
	g_atomic_int_set(&loop->started, 1);
	/* Run the main loop */
	g_main_loop_run(loop->loop);
	/* When the loop ends, we're done */
	IMQUIC_LOG(IMQUIC_LOG_VERB, "Leaving event loop thread '%s'...\n", loop->name);
	imquic_refcount_decrease(&loop->ref);
	return NULL;
}

/* Network source */
typedef struct imquic_network_source {
	imquic_source parent;
	imquic_network_endpoint *ne;
	GDestroyNotify destroy;
} imquic_network_source;
static void imquic_network_endpoint_receive(imquic_network_endpoint *ne) {
	if(ne == NULL || ne->fd == -1)
		return;
	uint8_t buffer[4906];
	imquic_network_address sender = { 0 };
	sender.addrlen = sizeof(sender.addr);
	int len = recvfrom(ne->fd, buffer, sizeof(buffer), 0, (struct sockaddr *)&sender.addr, &sender.addrlen);
	if(len > 0) {
		IMQUIC_LOG(IMQUIC_LOG_HUGE, "[%s] Received %d bytes\n", ne->name, len);
		imquic_quic_incoming_packet(ne, buffer, len, &sender);
	}
}
static gboolean imquic_network_source_prepare(GSource *source, gint *timeout) {
	*timeout = -1;
	return FALSE;
}
static gboolean imquic_network_source_dispatch(GSource *source, GSourceFunc callback, gpointer user_data) {
	imquic_network_source *ns = (imquic_network_source *)source;
	/* Receive the packet */
	imquic_network_endpoint_receive(ns->ne);
	imquic_quic_next_step(ns->ne);
	return G_SOURCE_CONTINUE;
}
static void imquic_network_source_finalize(GSource *source) {
	imquic_network_source *ns = (imquic_network_source *)source;
	if(ns && ns->ne) {
		if(ns->ne->source)
			ns->ne->source = NULL;
		imquic_network_endpoint_destroy(ns->ne);
		ns->ne = NULL;
	}
}
static GSourceFuncs imquic_network_source_funcs = {
	imquic_network_source_prepare,
	NULL,
	imquic_network_source_dispatch,
	imquic_network_source_finalize,
	NULL, NULL
};

/* Connection events */
typedef struct imquic_connection_source {
	imquic_source parent;
	imquic_connection *conn;
	GDestroyNotify destroy;
} imquic_connection_source;
static gboolean imquic_connection_source_prepare(GSource *source, gint *timeout) {
	imquic_connection_source *cs = (imquic_connection_source *)source;
	return (g_async_queue_length(cs->conn->queued_events) > 0);
}
static gboolean imquic_connection_source_dispatch(GSource *source, GSourceFunc callback, gpointer user_data) {
	imquic_connection_source *cs = (imquic_connection_source *)source;
	int ret = G_SOURCE_CONTINUE;
	imquic_connection_event *event = NULL;
	while((event = g_async_queue_try_pop(cs->conn->queued_events)) != NULL) {
		if(imquic_quic_queued_event(cs->conn, event) == G_SOURCE_REMOVE)
			ret = G_SOURCE_REMOVE;
	}
	imquic_quic_next_step(cs->conn->socket);
	return ret;
}
static void imquic_connection_source_finalize(GSource *source) {
	imquic_connection_source *cs = (imquic_connection_source *)source;
	imquic_refcount_decrease(&cs->conn->ref);
}
static GSourceFuncs imquic_connection_source_funcs = {
	imquic_connection_source_prepare,
	NULL,	/* We don't need check */
	imquic_connection_source_dispatch,
	imquic_connection_source_finalize,
	NULL, NULL
};

/* Helpers to get rid of a loop */
static void imquic_loop_free(const imquic_refcount *l_ref) {
	imquic_loop *loop = imquic_refcount_containerof(l_ref, imquic_loop, ref);
	g_free(loop->name);
	if(loop->loop != NULL)
		g_main_loop_unref(loop->loop);
	if(loop->ctx != NULL)
		g_main_context_unref(loop->ctx);
	g_free(loop);
}

/* Create a new event loop */
imquic_loop *imquic_loop_create(const char *name) {
	/* Check if we already have a loop named like that */
	imquic_mutex_lock(&loop_mutex);
	if(name == NULL)
		name = loop_default;
	imquic_loop *loop = g_hash_table_lookup(loops, name);
	if(loop != NULL && !g_atomic_int_get(&loop->destroyed)) {
		imquic_refcount_increase(&loop->ref);
		imquic_mutex_unlock(&loop_mutex);
		return loop;
	}
	/* Initialize main context and loop */
	loop = g_malloc0(sizeof(imquic_loop));
	loop->name = g_strdup(name);
	loop->ctx = g_main_context_new();
	loop->loop = g_main_loop_new(loop->ctx, FALSE);
	imquic_refcount_init(&loop->ref, imquic_loop_free);
	/* Start the thread that will handle the loop */
	GError *error = NULL;
	imquic_refcount_increase(&loop->ref);
	loop->thread = g_thread_try_new(loop->name, imquic_loop_thread, loop, &error);
	if(error != NULL) {
		/* We show the error but it's not fatal */
		IMQUIC_LOG(IMQUIC_LOG_ERR, "Got error %d (%s) trying to launch the event loop...\n",
			error->code, error->message ? error->message : "??");
		imquic_mutex_unlock(&loop_mutex);
		imquic_refcount_decrease(&loop->ref);
		imquic_loop_destroy(loop);
		g_error_free(error);
		return NULL;
	}
	while(!g_atomic_int_get(&loop->started))
		g_usleep(5000);
	/* Track the loop */
	imquic_refcount_increase(&loop->ref);
	g_hash_table_insert(loops, g_strdup(loop->name), loop);
	/* Done */
	imquic_mutex_unlock(&loop_mutex);
	return loop;
}

void imquic_loop_wakeup(imquic_loop *loop) {
	if(loop != NULL)
		g_main_context_wakeup(loop->ctx);
}

void imquic_loop_unref(imquic_loop *loop) {
	if(loop != NULL)
		imquic_refcount_decrease(&loop->ref);
}

void imquic_loop_destroy(imquic_loop *loop) {
	if(loop != NULL && g_atomic_int_compare_and_exchange(&loop->destroyed, 0, 1)) {
		if(loop->loop != NULL)
			g_main_loop_quit(loop->loop);
		if(loop->thread != NULL)
			g_thread_join(loop->thread);
		imquic_refcount_decrease(&loop->ref);
	}
}

/* Helpers to add events to the loop */
imquic_source *imquic_loop_poll_endpoint(imquic_loop *loop, void *e) {
	if(loop == NULL)
		loop = imquic_loop_create(NULL);
	imquic_network_source *ns = (imquic_network_source *)g_source_new(&imquic_network_source_funcs, sizeof(imquic_network_source));
	imquic_network_endpoint *ne = (imquic_network_endpoint *)e;
	ns->ne = ne;
	ne->source = ns;
	g_source_set_priority((GSource *)ns, G_PRIORITY_DEFAULT);
	g_source_add_unix_fd((GSource *)ns, ne->fd, G_IO_IN | G_IO_ERR);
	g_source_attach((GSource *)ns, loop->ctx);
	return (imquic_source *)ns;
}

imquic_source *imquic_loop_poll_connection(imquic_loop *loop, void *c) {
	if(loop == NULL)
		loop = imquic_loop_create(NULL);
	imquic_connection_source *cs = (imquic_connection_source *)g_source_new(&imquic_connection_source_funcs, sizeof(imquic_connection_source));
	imquic_connection *conn = (imquic_connection *)c;
	g_source_set_name((GSource *)cs, imquic_get_connection_name(conn));
	cs->conn = conn;
	imquic_refcount_increase(&cs->conn->ref);
	g_source_set_priority((GSource *)cs, G_PRIORITY_DEFAULT);
	g_source_attach((GSource *)cs, loop->ctx);
	return (imquic_source *)cs;
}

imquic_source *imquic_loop_add_timer(imquic_loop *loop, guint ms, GSourceFunc func, gpointer data) {
	if(loop == NULL)
		loop = imquic_loop_create(NULL);
	imquic_source *timer = (imquic_source *)g_timeout_source_new(ms);
	g_source_set_callback((GSource *)timer, func, data, NULL);
	g_source_attach((GSource *)timer, loop->ctx);
	g_source_unref((GSource *)timer);
	return timer;
}
