// Run from the checkout root. Only Git-tracked release files belong in the inventory.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, writeFileSync } from 'node:fs'

const target = 'SHA256SUMS.txt'
const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0')
  .filter(name => name && name !== target && !name.startsWith('.github/'))
  .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
if (!files.includes('.claude-plugin/plugin.json')) throw Error('Run from the plugin checkout root.')
const inventory = files.map(name => {
  if (/[\r\n\\]/.test(name) || !lstatSync(name).isFile()) throw Error('Unsupported release path ' + name)
  return createHash('sha256').update(readFileSync(name)).digest('hex') + '  ./' + name + '\n'
}).join('')

if (process.argv[2] === '--write') {
  writeFileSync(target, inventory)
} else if (readFileSync(target, 'utf8') !== inventory) {
  throw Error('Stale inventory. Stage new files, then run node .github/scripts/checksums.mjs --write')
}
console.log('Checked ' + files.length + ' release files.')
