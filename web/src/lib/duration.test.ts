import { describe, expect, it } from 'vitest'

import { intervalFromSeconds } from './duration'

describe('intervalFromSeconds', () => {
  it('shows an interval in the largest unit that holds it', () => {
    expect(intervalFromSeconds(604800)).toEqual({ value: '7', unit: 'days' })
    expect(intervalFromSeconds(86400)).toEqual({ value: '1', unit: 'days' })
    expect(intervalFromSeconds(5400)).toEqual({ value: '90', unit: 'minutes' })
    expect(intervalFromSeconds(7200)).toEqual({ value: '2', unit: 'hours' })
    expect(intervalFromSeconds(90)).toEqual({ value: '90', unit: 'seconds' })
    expect(intervalFromSeconds(0)).toEqual({ value: '0', unit: 'seconds' })
  })
})
