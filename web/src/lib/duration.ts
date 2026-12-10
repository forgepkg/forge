/**
 * Durations the admin screens take as a number and a unit (`7` days, `90`
 * minutes) while the API stores them in seconds: the retention policy's
 * intervals, the audit log's retention and a proxy's package delay.
 */
export type IntervalUnit = 'minutes' | 'hours' | 'days' | 'seconds'

/** The seconds in one of each unit. */
export const UNIT_SECONDS: Record<IntervalUnit, number> = {
  days: 86400,
  hours: 3600,
  minutes: 60,
  seconds: 1,
}

/** A number of seconds in the largest unit that holds it exactly. */
export function intervalFromSeconds(seconds: number): {
  value: string
  unit: IntervalUnit
} {
  for (const unit of ['days', 'hours', 'minutes'] as const) {
    if (seconds > 0 && seconds % UNIT_SECONDS[unit] === 0) {
      return { value: String(seconds / UNIT_SECONDS[unit]), unit }
    }
  }
  return { value: String(seconds), unit: 'seconds' }
}
