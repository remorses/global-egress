#!/usr/bin/env bun
import fs from 'node:fs'
import path from 'node:path'
import timers from 'node:timers/promises'
import url from 'node:url'

const REQUEST_TIMEOUT_MS = 8_000
const DEFAULT_INTERVAL_S = 60
const UP = '# HELP global_egress_up Control API reachable.\n# TYPE global_egress_up gauge\n'

export function formatMetrics({ stats, extended, countries, entries }: {
  stats: string | null; extended: string | null; countries: string | null; entries: string | null
}) {
  if (!stats) return `${UP}global_egress_up 0\n`
  const lines = [`${UP}global_egress_up 1`]
  const declared = new Set(Array.from((extended || '').matchAll(/^# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) .*/gm), match => match[1]))
  for (const match of stats.matchAll(/^\s*"([a-z_]*)": ([0-9]+),?$/gm)) {
    const [, key, value] = match
    const metric = `global_egress_${key}`
    if (declared.has(metric)) continue
    lines.push(`# TYPE ${metric} ${key!.endsWith('_total') ? 'counter' : 'gauge'}`, `${metric} ${value}`)
  }
  lines.push('# HELP global_egress_country_acquisitions_total Successful exit selections by country.',
    '# TYPE global_egress_country_acquisitions_total counter')
  let country = ''
  for (const line of (countries || '').split('\n')) {
    if (line.includes('"country":')) country = line.replace(/.*"country": *"/, '').replace(/".*/, '')
    if (line.includes('"acquisitions":') && country) {
      lines.push(`global_egress_country_acquisitions_total{country="${country}"} ${line.replace(/[^0-9]/g, '')}`)
      country = ''
    }
  }
  lines.push(extended === null ? '# global-egress extended metrics unavailable' : extended.trimEnd())
  lines.push('# HELP global_egress_entry_open Entry tunnel is established.', '# TYPE global_egress_entry_open gauge',
    '# HELP global_egress_entry_bytes_sent_total Bytes relayed client to internet through this entry.',
    '# TYPE global_egress_entry_bytes_sent_total counter',
    '# HELP global_egress_entry_bytes_received_total Bytes relayed internet to client through this entry.',
    '# TYPE global_egress_entry_bytes_received_total counter')
  let depth = 0
  let entry = { id: '', region: '', open: 0, sent: '', received: '' }
  for (const line of (entries || '').split('\n')) {
    const before = depth
    depth += (line.match(/\{/g)?.length || 0) - (line.match(/\}/g)?.length || 0)
    if (line.includes('"id":')) entry.id = line.replace(/.*"id": *"/, '').replace(/".*/, '')
    if (line.includes('"region":')) entry.region = line.replace(/.*"region": *"/, '').replace(/".*/, '')
    if (line.includes('"open":')) entry.open = line.includes('true') ? 1 : 0
    if (line.includes('"bytes_sent":')) entry.sent = line.replace(/[^0-9]/g, '')
    if (line.includes('"bytes_received":')) entry.received = line.replace(/[^0-9]/g, '')
    if (before === 2 && depth === 1 && entry.id) {
      const labels = `entry="${entry.id}",region="${entry.region}"`
      lines.push(`global_egress_entry_open{${labels}} ${entry.open}`,
        `global_egress_entry_bytes_sent_total{${labels}} ${entry.sent || '0'}`,
        `global_egress_entry_bytes_received_total{${labels}} ${entry.received || '0'}`)
      entry = { id: '', region: '', open: 0, sent: '', received: '' }
    }
  }
  return `${lines.join('\n')}\n`
}

export async function collect({ control, token, directory, signal }: {
  control: string; token: string; directory: string; signal: AbortSignal
}) {
  const get = async (route: string) => {
    signal.throwIfAborted()
    const endpoint = `${control}${route}`
    if (endpoint.startsWith('file://')) {
      return fs.promises.readFile(url.fileURLToPath(endpoint), { encoding: 'utf8', signal })
        .catch(cause => new Error('Control fixture could not be read', { cause }))
    }
    const response = await fetch(endpoint, {
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      signal: AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
    }).catch(cause => new Error('Control request failed', { cause }))
    if (response instanceof Error) return response
    if (!response.ok) {
      await response.body?.cancel()
      return new Error('Control request was refused')
    }
    return response.text().catch(cause => new Error('Control response could not be read', { cause }))
  }
  const stats = await get('/v1/stats')
  const extended = stats instanceof Error || !stats ? null : await get('/v1/metrics')
  const countries = stats instanceof Error || !stats ? null : await get('/v1/country-acquisitions')
  const entries = stats instanceof Error || !stats ? null : await get('/v1/entries')
  const text = formatMetrics({
    stats: stats instanceof Error ? null : stats,
    extended: extended instanceof Error ? null : extended,
    countries: countries instanceof Error ? null : countries,
    entries: entries instanceof Error ? null : entries,
  })
  signal.throwIfAborted()
  fs.mkdirSync(directory, { recursive: true })
  fs.chmodSync(directory, 0o755)
  const temporary = path.join(directory, `global_egress.prom.${process.pid}`)
  try {
    fs.writeFileSync(temporary, text, { mode: 0o644 })
    fs.chmodSync(temporary, 0o644)
    signal.throwIfAborted()
    fs.renameSync(temporary, path.join(directory, 'global_egress.prom'))
  } finally {
    fs.rmSync(temporary, { force: true })
  }
}

if (import.meta.main) {
  const controller = new AbortController()
  const stop = () => { process.exitCode = 143; controller.abort() }
  for (const signal of ['SIGHUP', 'SIGINT', 'SIGTERM'] as const) process.once(signal, stop)
  const run = async () => {
    const tokenFile = process.env.CONTROL_TOKEN_FILE
    const token = tokenFile
      ? await fs.promises.readFile(tokenFile, 'utf8').then(text => text.replace(/[\r\n]/g, ''))
        .catch(cause => new Error('control token file is not readable', { cause }))
      : ''
    if (token instanceof Error) return token
    if (tokenFile && !/^[A-Za-z0-9._~-]+$/.test(token)) return new Error('control token file contains an invalid token')
    const intervalMs = Number(process.env.INTERVAL || DEFAULT_INTERVAL_S) * 1_000
    if (!Number.isFinite(intervalMs) || intervalMs < 0) return new Error('INTERVAL must be a nonnegative number of seconds')
    const options = {
      control: process.env.CONTROL || 'http://127.0.0.1:8080',
      directory: process.env.OUT_DIR || '/var/lib/node_exporter/textfile_collector',
      token, signal: controller.signal,
    }
    do {
      await collect(options)
      if (process.argv[2] === 'once') return
      await timers.setTimeout(intervalMs, undefined, { signal: controller.signal })
    } while (!controller.signal.aborted)
  }
  try {
    const result = await run().catch(cause => controller.signal.aborted ? undefined : new Error('collector failed', { cause }))
    if (result instanceof Error) { console.error(result.message); process.exitCode = 1 }
  } finally {
    for (const signal of ['SIGHUP', 'SIGINT', 'SIGTERM'] as const) process.removeListener(signal, stop)
  }
}
