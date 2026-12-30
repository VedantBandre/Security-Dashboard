import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { createDraft, listTypes, previewDraft } from '../frontend/src/lib/policyDraft.js'

const limit = 64 * 1024
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/
const scope = 'Uses starter rules (block domains, allow matching port AND device, deny all others). No live squid.conf is read.'

function readList(directory, filename) {
  const path = join(directory, filename)
  if (!lstatSync(path).isFile()) throw new Error()
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || stat.size > limit) throw new Error()
    // Limit actual reads too, even if a copy grows after the size check.
    const bytes = Buffer.alloc(limit + 1)
    let size = 0
    while (size <= limit) {
      const n = readSync(fd, bytes, size, bytes.length - size)
      if (!n) break
      size += n
    }
    if (size > limit) throw new Error()
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size))
  } finally {
    closeSync(fd)
  }
}

function convert(args) {
  if (args.length !== 4 || args.some(arg => !arg.trim())) {
    return 'Usage: node scripts/squid-snapshot.mjs <directory-of-authorized-copies> <policy> <version> <new-output.json>'
  }
  const [folder, policy, version, output] = args
  if (!identifier.test(policy) || !identifier.test(version)) return 'Invalid policy or version identifier.'
  const draft = createDraft()
  const names = draft.acls.map(group => listTypes.get(group.type)[2])
  try {
    const directory = resolve(folder)
    if (!lstatSync(directory).isDirectory()) throw new Error()
    draft.lists = names.map(name => readList(directory, name))
  } catch {
    return 'Provide regular UTF-8 copies of ban_domains.txt, allowed_ports.txt and allowed_mac.txt, up to 64 KiB each.'
  }
  const { snapshot, errors } = previewDraft({ ...draft, policy, version })
  if (errors.length) return names[errors[0].index] + ' — ' + errors[0].message
  if (snapshot.acls.some(group => !group.entries.length)) return 'Every list must include at least one entry.'
  const json = JSON.stringify({ ...snapshot, exported_at: new Date().toISOString() }) + '\n'
  if (Buffer.byteLength(json) > limit) return 'The snapshot exceeds 64 KiB.'
  try {
    writeFileSync(output, json, { flag: 'wx', mode: 0o600 })
  } catch {
    return 'Could not save the snapshot. Choose a new file in a writable directory.'
  }
}

const error = convert(process.argv.slice(2))
if (error) {
  console.error(error, scope)
  process.exitCode = 1
} else {
  console.log('Saved a version 1 review snapshot.', scope)
}
