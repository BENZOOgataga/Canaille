#!/usr/bin/env node
// Canaille env keys: prints the key names of a .env file, never the values.
//
// Agents often need the format of a .env file (which keys exist) but never
// the secrets in it. The guard refuses direct reads of .env files and points
// agents here. Output: one "NAME=" line per key, in file order. Nothing of a
// value is printed: not its length, not its first characters, not whether it
// is empty. Comments and other lines are skipped.
//
// Zero dependencies. Node 20 or later.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const KEY = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{0,99})\s*=/

export function keyNames(text) {
  const names = []
  for (const line of String(text).split(/\r?\n/)) {
    const m = KEY.exec(line)
    if (m) names.push(m[1])
  }
  return names
}

function main() {
  const files = process.argv.slice(2)
  if (!files.length) {
    process.stderr.write('usage: canaille-env-keys <file> [file...]\n')
    process.exitCode = 2
    return
  }
  for (const file of files) {
    let text
    try {
      text = readFileSync(file, 'utf8')
    } catch (err) {
      // The error code only: a message could carry more than needed.
      process.stdout.write(`# ${path.basename(file)}: cannot read (${err.code || 'error'})\n`)
      continue
    }
    process.stdout.write(`# ${path.basename(file)}\n`)
    for (const name of keyNames(text)) process.stdout.write(`${name}=\n`)
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
