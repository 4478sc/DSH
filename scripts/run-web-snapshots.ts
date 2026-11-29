/** Run serial browser owners before one bounded snapshot pool. */
import { spawn } from 'node:child_process'
import { pnpmInvocation } from './pnpm-invocation.ts'

const serialFiles = [
  'apps/web/tests/hmr-live.e2e.ts',
  'apps/web/tests/client-plugin-live.e2e.ts',
  // Recorded SVG streaming retains live heartbeat assertions; reserve its browser CPU budget.
  'apps/web/tests/present-svg.e2e.ts',
]
const workerRaw = process.env.DSH_WEB_SNAPSHOT_WORKERS
const workers = Number.parseInt(workerRaw ?? '', 10)
if (!Number.isSafeInteger(workers) || workers < 1 || String(workers) !== workerRaw) {
  throw new Error(`DSH_WEB_SNAPSHOT_WORKERS must be a positive integer, got ${JSON.stringify(workerRaw)}.`)
}
const shard = parseShard(process.env.DSH_WEB_SNAPSHOT_SHARD)
const invocation = pnpmInvocation(['exec', 'vitest', 'run', '--config', 'vitest.web.config.ts'])
const poolArgs = [
  ...invocation.args,
  ...serialFiles.map(file => `--exclude=${file}`),
  '--fileParallelism',
  `--maxWorkers=${String(workers)}`,
  // A sharded lane splits the pool by file; shard 1 keeps the serial files,
  // which stay sequential because each needs the whole machine's browser CPU.
  ...(shard === undefined ? [] : [`--shard=${String(shard[0])}/${String(shard[1])}`]),
]
let serialStatus = 0
if (shard === undefined || shard[0] === 1) {
  for (const file of serialFiles) {
    serialStatus = await run(invocation.command, [...invocation.args, file])
    if (serialStatus !== 0) break
  }
}
process.exitCode = serialStatus === 0 ? await run(invocation.command, poolArgs) : serialStatus

/**
 * Parse `DSH_WEB_SNAPSHOT_SHARD` (`index/count`) into its parts.
 * @param raw - the environment value.
 * @returns the shard index and count, or undefined when unset.
 */
function parseShard(raw: string | undefined): readonly [number, number] | undefined {
  if (raw === undefined || raw === '') return undefined
  const match = /^(\d+)\/(\d+)$/u.exec(raw)
  if (match === null) throw new Error(`DSH_WEB_SNAPSHOT_SHARD must look like 1/2, got ${JSON.stringify(raw)}.`)
  const index = Number(match[1])
  const count = Number(match[2])
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(count) || count < 1 || index < 1 || index > count) {
    throw new Error(`DSH_WEB_SNAPSHOT_SHARD must be a shard of its own count, got ${JSON.stringify(raw)}.`)
  }
  return [index, count]
}

function run(command: string, args: string[]): Promise<number> {
  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, { stdio: 'inherit' })
    child.once('error', reject)
    child.once('exit', (exitCode, signalCode) => {
      if (signalCode !== null) {
        console.error(`web snapshots terminated by ${signalCode}`)
        resolveRun(1)
        return
      }
      resolveRun(exitCode ?? 1)
    })
  })
}
