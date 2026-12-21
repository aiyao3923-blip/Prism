/**
 * Spectra v2 SSE Events Stream Route.
 */

/**
 * @param {any} router
 * @param {any} ctx
 */
export function registerEventsRoutes(router, ctx) {
  router.get(
    '/v2/events',
    {
      scope: 'read',
      rawResponse: true,
      exemptRequestTimeout: true,
      allowDuringEmergencyStop: true,
    },
    async (reqCtx) => {
      const topics = reqCtx.query.get('topics')
      const lastEventId =
        reqCtx.headers['last-event-id'] ??
        reqCtx.query.get('lastEventId') ??
        reqCtx.query.get('last_event_id')

      ctx.eventBus.subscribe(reqCtx.req, reqCtx.res, {
        topics,
        lastEventId,
      })
    },
  )
}
