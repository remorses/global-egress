import { $ } from 'bun'
import { expect, test } from 'bun:test'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { collect, formatMetrics } from './collector.ts'

const extended = [
  '# HELP global_egress_request_results_total Completed proxy requests by result, selected country, and entry.',
  '# TYPE global_egress_request_results_total counter',
  'global_egress_request_results_total{result="success",country="jp",entry="entry-jp"} 3',
  '# HELP global_egress_request_duration_seconds Request setup duration until upstream readiness.',
  '# TYPE global_egress_request_duration_seconds histogram',
  'global_egress_request_duration_seconds_bucket{result="success",country="jp",entry="entry-jp",le="0.25"} 3',
  'global_egress_request_duration_seconds_bucket{result="success",country="jp",entry="entry-jp",le="+Inf"} 3',
  'global_egress_request_duration_seconds_sum{result="success",country="jp",entry="entry-jp"} 0.375',
  'global_egress_request_duration_seconds_count{result="success",country="jp",entry="entry-jp"} 3',
  'global_egress_requested_country_total{country="jp"} 3', 'global_egress_selected_country_total{country="jp"} 3',
  'global_egress_country_fallback_total{requested="us",selected="jp"} 1',
  'global_egress_payload_bytes_total{direction="sent",country="jp",entry="entry-jp"} 128',
  'global_egress_tunnel_opens_total{role="entry",result="success"} 1', '',
].join('\n')
const stats = JSON.stringify({ slots: 3, acquisitions: 4 }, null, 2)
const countries = JSON.stringify({ countries: [{ country: 'jp', acquisitions: 3 }, { country: 'us', acquisitions: 1 }] }, null, 2)
const entries = JSON.stringify({ entries: [
  { id: 'entry-jp', region: 'jp', latency: { last: 5 }, open: true, bytes_sent: 123, bytes_received: 456 },
  { id: 'entry-us', region: 'us', open: false },
] }, null, 2)

test('collector preserves metrics, exact counter digits, nested entries, and TYPE deduplication', () => {
  const metrics = formatMetrics({ stats, extended, countries, entries })
  for (const line of extended.trimEnd().split('\n')) expect(metrics).toContain(line)
  for (const line of [
    'global_egress_slots 3', 'global_egress_acquisitions 4',
    'global_egress_country_acquisitions_total{country="jp"} 3',
    'global_egress_country_acquisitions_total{country="us"} 1',
    'global_egress_entry_open{entry="entry-jp",region="jp"} 1',
    'global_egress_entry_bytes_sent_total{entry="entry-jp",region="jp"} 123',
    'global_egress_entry_bytes_received_total{entry="entry-jp",region="jp"} 456',
    'global_egress_entry_bytes_sent_total{entry="entry-us",region="us"} 0',
  ]) expect(metrics).toContain(line)
  const overlap = formatMetrics({
    stats: JSON.stringify({ slots: 3, unique_batches: 0, requests_total: 9007199254740992 }, null, 2).replace('9007199254740992', '9007199254740993'),
    extended: '# HELP global_egress_unique_batches Unique-IP batches currently live.\n# TYPE global_egress_unique_batches gauge\nglobal_egress_unique_batches 0\n',
    countries, entries,
  })
  const types = [...overlap.matchAll(/^# TYPE (\S+) /gm)].map(match => match[1])
  expect(types.length).toBe(new Set(types).size)
  expect(overlap).toContain('global_egress_requests_total 9007199254740993')
  expect(formatMetrics({ stats: null, extended: null, countries: null, entries: null }))
    .toBe('# HELP global_egress_up Control API reachable.\n# TYPE global_egress_up gauge\nglobal_egress_up 0\n')
})

test('real collector HTTP requests authenticate without leaking tokens and discard HTTP error bodies', async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-collector-test.'))
  const signal = AbortSignal.timeout(30_000)
  const token = 'g2-collector-token-ulw'
  let requiredToken = ''
  let missingMetrics = false
  const requests: string[] = []
  const server = Bun.serve({
    hostname: '127.0.0.1', port: 0,
    fetch(request) {
      const route = new URL(request.url).pathname
      const auth = request.headers.get('Authorization') || ''
      requests.push(`${route}\t${auth}`)
      if (requiredToken && auth !== `Bearer ${requiredToken}`) return new Response('', { status: 401 })
      if (route === '/v1/metrics' && missingMetrics) return Response.json({ error: 'not found' }, { status: 404 })
      const fixtures = new Map([
        ['/v1/stats', stats], ['/v1/metrics', extended], ['/v1/country-acquisitions', countries], ['/v1/entries', entries],
      ])
      return new Response(fixtures.get(route) || '{}')
    },
  })
  try {
    console.log('Retain the original dashboard and OpenRC contract checks')
    await $`jq -e -f ${import.meta.dir}/dashboard-check.jq ${import.meta.dir}/../grafana/global-egress.json`.quiet()
    expect(fs.readFileSync(`${import.meta.dir}/global-egress-metrics.openrc`, 'utf8')).toMatch(/^export CONTROL CONTROL_TOKEN_FILE$/m)
    for (const configured of ['', token]) {
      requests.length = 0
      requiredToken = configured
      await collect({ control: server.url.href.replace(/\/$/, ''), token: configured, directory: `${work}/metrics`, signal })
      for (const route of ['/v1/stats', '/v1/country-acquisitions', '/v1/metrics', '/v1/entries']) {
        expect(requests).toContain(`${route}\t${configured ? `Bearer ${configured}` : ''}`)
      }
      expect(fs.readFileSync(`${work}/metrics/global_egress.prom`, 'utf8')).not.toContain(token)
    }
    requiredToken = ''
    missingMetrics = true
    await collect({ control: server.url.href.replace(/\/$/, ''), token: '', directory: `${work}/metrics`, signal })
    const output = fs.readFileSync(`${work}/metrics/global_egress.prom`, 'utf8')
    expect(output).toContain('# global-egress extended metrics unavailable')
    expect(output).not.toContain('not found')
  } finally {
    await server.stop(true)
    fs.rmSync(work, { recursive: true, force: true })
  }
})

test('compiled collector needs no installed Bun, stops on SIGTERM, and removes temporary output', async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-collector-runtime.'))
  let child: Bun.Subprocess<'ignore', 'pipe', 'pipe'> | undefined
  try {
    const binary = `${work}/global-egress-collector`
    console.log('Compile the actual collector runtime and test its service lifecycle')
    await $`${process.execPath} ${import.meta.dir}/build-collector.ts bun ${binary}`.quiet()
    fs.mkdirSync(`${work}/api/v1`, { recursive: true })
    for (const [name, text] of Object.entries({ stats, metrics: extended, entries, 'country-acquisitions': countries })) {
      fs.writeFileSync(`${work}/api/v1/${name}`, text)
    }
    const directory = `${work}/metrics`
    const temp = `${work}/tmp`
    fs.mkdirSync(directory)
    fs.mkdirSync(temp)
    const token = 'g2-service-test-token'
    fs.writeFileSync(`${work}/token`, `${token}\n`, { mode: 0o600 })
    let notifyReady: () => void = () => {}
    const ready = new Promise<void>(resolve => { notifyReady = resolve })
    const watcher = fs.watch(directory, () => {
      if (fs.existsSync(`${directory}/global_egress.prom`)) notifyReady()
    })
    try {
      child = Bun.spawn([binary], {
        env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', CONTROL: `file://${work}/api`, OUT_DIR: directory,
          CONTROL_TOKEN_FILE: `${work}/token`, TMPDIR: temp, INTERVAL: '30' },
        stdin: 'ignore', stdout: 'pipe', stderr: 'pipe',
      })
      await ready
      const args = await $`ps -ww -p ${child.pid} -o args=`.quiet().text()
      expect(args).not.toContain(token)
      child.kill('SIGTERM')
      expect(await child.exited).toBe(143)
      expect(`${await new Response(child.stdout).text()}${await new Response(child.stderr).text()}`).not.toContain(token)
      expect(fs.readdirSync(directory)).toEqual(['global_egress.prom'])
      expect(fs.readdirSync(temp)).toEqual([])
      expect(fs.readFileSync(`${directory}/global_egress.prom`, 'utf8')).toBe(formatMetrics({ stats, extended, countries, entries }))
      expect(fs.statSync(`${directory}/global_egress.prom`).mode & 0o777).toBe(0o644)
    } finally {
      watcher.close()
    }
  } finally {
    if (child?.exitCode === null) { child.kill('SIGTERM'); await child.exited }
    fs.rmSync(work, { recursive: true, force: true })
  }
}, 30_000)
