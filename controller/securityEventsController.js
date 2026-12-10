const { getSecurityEvents } = require('../services/securityEvents/securityEventsService');
const { securityEventsToCsv } = require('../services/securityEvents/securityEventsCsvFormatter');

async function exportSecurityEvents(req, res) {
  try {
    const { from, to, format = 'json' } = req.query;

    const toDate = to ? new Date(to) : new Date();
    const fromDate = from
      ? new Date(from)
      : new Date(toDate.getTime() - 7 * 24 * 60 * 60 * 1000);

    const { events, incidents, unavailableSources } = await getSecurityEvents(fromDate, toDate);
    if (unavailableSources) res.setHeader('X-Unavailable-Event-Sources', unavailableSources.join(','));

    if (format === 'csv') {
      const csv = securityEventsToCsv(events);
      const fileName = `securityevent_${fromDate.toISOString().split('T')[0]}_${toDate
        .toISOString()
        .split('T')[0]}.csv`;

      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
      return res.status(200).send(csv);
    }

    const payload = {
      range: {
        from: fromDate.toISOString(),
        to: toDate.toISOString(),
      },
      summary: {
        totalEvents: events.length,
        totalIncidents: incidents.length,
        ...(unavailableSources && { unavailableSources }),
      },
      events,
      incidents,
    };

    res.setHeader('Content-Type', 'application/json');
    return res.status(200).send(JSON.stringify(payload, null, 2));
  } catch (e) {
    console.error('Error exporting security events:', e);
    return res.status(500).json({ error: 'Failed to export security events' });
  }
}

module.exports = {
  exportSecurityEvents,
};
