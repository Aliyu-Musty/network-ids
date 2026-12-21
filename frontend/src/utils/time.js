/**
 * Parses a timestamp string as UTC if it has no explicit timezone offset,
 * or respects its existing timezone offset if already timezone-aware.
 */
export function parseUtcDate(value) {
  if (!value) return null;
  if (value instanceof Date) return value;

  const str = String(value).trim();
  const hasTimezone = /(?:Z|[+-]\d{2}:\d{2}|[+-]\d{4})$/i.test(str);
  const normalized = hasTimezone ? str : `${str}Z`;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Formats a timestamp in Africa/Lagos (WAT, UTC+1) local time.
 */
export function formatLagosTime(value, includeSeconds = true) {
  const date = parseUtcDate(value);
  if (!date) return 'Just now';

  return new Intl.DateTimeFormat('en-NG', {
    timeZone: 'Africa/Lagos',
    hour: '2-digit',
    minute: '2-digit',
    ...(includeSeconds ? { second: '2-digit' } : {}),
    hour12: false,
  }).format(date);
}
