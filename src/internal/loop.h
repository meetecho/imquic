/*! \file   loop.h
 * \author Lorenzo Miniero <lorenzo@meetecho.com>
 * \copyright MIT License
 * \brief  Event loop (headers)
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

#ifndef IMQUIC_LOOP_H
#define IMQUIC_LOOP_H

#include <stdint.h>

#include <glib.h>

#include "../imquic/refcount.h"

/*! \brief Initialize the event loop management */
void imquic_loop_init(void);
/*! \brief Deinitialize the event loop management */
void imquic_loop_deinit(void);

/*! \brief Event loop instance */
typedef struct imquic_loop {
	/*! \brief Name of the loop */
	char *name;
	/*! \brief Context */
	GMainContext *ctx;
	/*! \brief Loop */
	GMainLoop *loop;
	/*! \brief Thread associated to the loop */
	GThread *thread;
	/*! \brief Whether the loop has started */
	volatile int started;
	/*! \brief Whether this instance has been destroyed (reference counting) */
	volatile int destroyed;
	/*! \brief Reference counter */
	imquic_refcount ref;
} imquic_loop;

/*! \brief Create a new event loop */
imquic_loop *imquic_loop_create(const char *name);
/*! \brief Helper method to wake an event loop, in case it's waiting
 * for something and we need to refresh the list of events to monitor */
void imquic_loop_wakeup(imquic_loop *loop);
/*! \brief Unref an event loop */
void imquic_loop_unref(imquic_loop *loop);
/*! \brief Destroy an event loop */
void imquic_loop_destroy(imquic_loop *loop);

/*! \brief Event source base */
typedef struct imquic_source {
	/*! \brief All event sources are actually extensions of the GLib \c GSource */
	GSource parent;
} imquic_source;

/** @name Adding sources to the loop
 */
///@{
/*! \brief Monitor an endpoint socket as part of the loop
 * @param loop The imquic_loop instance to monitor the endpoint on
 * @param e Opaque pointer to a imquic_network_endpoint instance
 * @returns A pointer to the imquic_source, if successful, or NULL otherwise */
imquic_source *imquic_loop_poll_endpoint(imquic_loop *loop, void *e);
/*! \brief Monitor events associated to a connection in the core as part of the loop
 * @param loop The imquic_loop instance to monitor the events on
 * @param c Opaque pointer to a imquic_connection instance
 * @returns A pointer to the imquic_source, if successful, or NULL otherwise */
imquic_source *imquic_loop_poll_connection(imquic_loop *loop, void *c);
/*! \brief Helper method to add a timed source to the loop, to fire
 * the provided callback every tot milliseconds and passing the provided data.
 * @param loop The imquic_loop instance to launch the timer on
 * @param ms Call the callback every tot milliseconds
 * @param func Callback to invoke when the regular timer fires
 * @param data Optional user data to pass to the callback function, for correlation purposes
 * @returns A pointer to the imquic_source, if successful, or NULL otherwise */
imquic_source *imquic_loop_add_timer(imquic_loop *loop, guint ms, GSourceFunc func, gpointer data);
///@}

#endif
