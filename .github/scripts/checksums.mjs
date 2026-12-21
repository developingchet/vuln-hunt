// Run from the checkout root. Only Git-tracked release files belong in the inventory.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

const target = 'SHA256SUMS.txt'
// The index records what each path is, so links and submodules are refused by mode.
const entries = execFileSync('git', ['ls-files', '--stage', '-z'], { encoding: 'utf8' }).split('\0')
  .filter(Boolean)
  .map(entry => ({ mode: entry.slice(0, 6), name: entry.slice(entry.indexOf('\t') + 1) }))
  .filter(({ name }) => name !== target && !name.startsWith('.github/'))
  .sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)))
if (!entries.some(({ name }) => name === '.claude-plugin/plugin.json')) throw Error('Run from the plugin checkout root.')
const inventory = entries.map(({ mode, name }) => {
  if (/[\r\n\\]/.test(name) || !mode.startsWith('100')) throw Error('Unsupported release path ' + name)
  return createHash('sha256').update(readFileSync(name)).digest('hex') + '  ./' + name + '\n'
}).join('')

if (process.argv[2] === '--write') {
  writeFileSync(target, inventory)
} else if (readFileSync(target, 'utf8') !== inventory) {
  throw Error('Stale inventory. Stage new files, then run node .github/scripts/checksums.mjs --write')
}
console.log('Checked ' + entries.length + ' release files.')
