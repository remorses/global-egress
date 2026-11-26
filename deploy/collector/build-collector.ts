#!/usr/bin/env bun
import { $ } from 'bun'
import fs from 'node:fs'
import path from 'node:path'

const root = path.resolve(import.meta.dir, '../..')
const [target = 'bun', output = `${root}/bin/global-egress-collector`] = process.argv.slice(2)
if (!/^bun(?:-(?:linux|darwin)-(?:x64|arm64)(?:-musl|-baseline)?)?$/.test(target)) {
  console.error('usage: bun build-collector.ts [bun|bun-linux-x64-musl|bun-linux-arm64-musl|...] [output]')
  process.exitCode = 2
} else {
  fs.mkdirSync(path.dirname(path.resolve(output)), { recursive: true })
  console.log(`Compile standalone collector for ${target}`)
  await $`${process.execPath} build --compile ${`--target=${target}`} \
    --no-compile-autoload-dotenv --no-compile-autoload-bunfig --no-compile-autoload-tsconfig --no-compile-autoload-package-json \
    ${import.meta.dir}/collector.ts --outfile ${output}`
}
