import { describe, expect, it } from 'vitest'
import { CI_TIME_SCALE, PERFORMANCE_BUDGET_HEADROOM, ciTimeBudget } from '../benchmarks/support/calibration.ts'

const EPYC_7763 = 'AMD EPYC 7763 64-Core Processor'
const EPYC_9V74 = 'AMD EPYC 9V74 80-Core Processor'

describe('benchmark CI time budget', () => {
  it('scales an unmatched machine by the shared default', () => {
    expect(ciTimeBudget(1000, 'Some Unlisted CPU')).toBe(Math.ceil(1000 * CI_TIME_SCALE * PERFORMANCE_BUDGET_HEADROOM))
  })

  it('scales the reference machine by the shared default', () => {
    expect(ciTimeBudget(1000, 'Apple M4 Pro')).toBe(Math.ceil(1000 * CI_TIME_SCALE * PERFORMANCE_BUDGET_HEADROOM))
  })

  it.each([EPYC_7763, EPYC_9V74])('scales the hosted runner %s by its reviewed ratio', (cpuModel) => {
    expect(ciTimeBudget(1000, cpuModel)).toBe(Math.ceil(1000 * 2.8 * PERFORMANCE_BUDGET_HEADROOM))
    // The hosted ratio must stay above the shared default, or the profile is dead weight.
    expect(ciTimeBudget(1000, cpuModel)).toBeGreaterThan(ciTimeBudget(1000, 'Some Unlisted CPU'))
  })

  it('covers the slowest hosted medians that failed the shared ratio', () => {
    // Long-Session measured 4703 ms and conversation-fold 407.9 ms against the
    // 1800 ms and 150 ms reference expectations (CI run 46288990905, PR 20).
    expect(ciTimeBudget(1800, EPYC_7763)).toBeGreaterThanOrEqual(4703)
    expect(ciTimeBudget(150, EPYC_7763)).toBeGreaterThanOrEqual(408)
  })
})
