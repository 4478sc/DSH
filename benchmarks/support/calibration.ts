/** Shared conversion from reference-machine expectations to CI time budgets. */

import { cpus } from 'node:os'
import { MACHINE_PROFILES, matchMachineProfile } from './machine-profiles.ts'

/** `os.cpus()[0].model` of the calibration reference machine. */
export const REFERENCE_MACHINE = 'Apple M4 Pro'
/** Wall-time ratio from the x64 CI runner to the arm64 reference machine when no machine profile matches. */
export const CI_TIME_SCALE = 2
/** Allowed variance above the calibrated expectation. */
export const PERFORMANCE_BUDGET_HEADROOM = 1.25

/**
 * Convert a reference-machine duration into its CI wall-time budget.
 *
 * A reviewed machine profile may carry its own measured ratio; the hosted
 * runners measure slower than the shared default, so one ratio cannot fit both.
 * @param expectedMs - Expected duration on the reference machine.
 * @param cpuModel - `os.cpus()[0].model` of the measuring machine.
 * @returns Integer CI budget including machine scaling and variance headroom.
 */
export function ciTimeBudget(expectedMs: number, cpuModel: string = cpus()[0]?.model ?? ''): number {
  const profileId = matchMachineProfile(cpuModel)
  const scale = MACHINE_PROFILES.find(profile => profile.id === profileId)?.ciTimeScale ?? CI_TIME_SCALE
  return Math.ceil(expectedMs * scale * PERFORMANCE_BUDGET_HEADROOM)
}
