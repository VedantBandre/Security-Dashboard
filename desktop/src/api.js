import { invoke } from '@tauri-apps/api/core'

// The shell binds the practice adapter only after Rust opens that workspace.
let practiceEpoch = null

export function bindPractice(epoch) {
  practiceEpoch = epoch
}

async function send(command, request) {
  const epoch = practiceEpoch
  if (epoch === null) throw new Error('Open the practice workspace first.')
  try {
    return await invoke(command, { epoch, request })
  } catch (reason) {
    throw new Error(typeof reason === 'string' ? reason : 'Could not open the offline workspace.')
  }
}

const read = (op, args = {}) => send('read_practice', { op, ...args })
const change = (op, args) => send('change_practice', { op, ...args })
export const fetchEvents = () => read('events')
export const fetchStats = () => read('stats')
export const fetchSuspicious = () => read('suspicious')
export const fetchFindings = () => read('findings')
export const fetchFinding = id => read('finding', { id })
export const fetchInvestigations = () => read('cases')
export const fetchInvestigation = id => read('case', { id })
export const fetchAssignableUsers = () => read('analysts')
export const fetchCaseEvidence = id => read('evidence', { id })
export const fetchScannerReports = () => read('reports')
export const fetchScannerReport = id => read('report', { id: Number(id) })
export const fetchFirewallSnapshots = () => read('snapshots')
export const compareFirewallSnapshots = (before, after) =>
  read('compare', { before: Number(before), after: Number(after) })
export const createInvestigation = ({ finding_id, title }) => change('create', { finding_id, title })
export const updateInvestigation = (id, patch) => change('update', { id, patch })
export const addInvestigationNote = (id, { text }) => change('note', { id, text })
export const attachCaseEvidence = (id, { note, ...source }) => change('attach', { id, note, source })
