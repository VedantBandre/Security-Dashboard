import { invoke } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'

export function useJournal(epoch, setRefresh) {
  const [grant, setGrant] = useState(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const controlling = useRef(false)
  const session = grant?.session
  const generation = grant?.generation
  const running = ['starting', 'empty', 'following'].includes(session?.state)

  useEffect(() => {
    if (!running || pending) return
    let cancelled = false
    let timer
    async function poll() {
      if (cancelled || controlling.current) return
      let delay = 3000
      try {
        const result = await invoke('journal_action', { epoch, action: { op: 'poll', generation } })
        if (cancelled || controlling.current) return
        if (result) {
          setGrant(result)
          setError('')
          if (result.added) setRefresh(n => n + 1)
          if (result.session.more) delay = 250
        }
      } catch {
        if (!cancelled) setError('Journal check failed. Check coverage or revoke access and try again.')
      }
      if (!cancelled) timer = setTimeout(poll, delay)
    }
    timer = setTimeout(poll, 0)
    return () => { cancelled = true; clearTimeout(timer) }
  }, [epoch, generation, running, pending, setRefresh])

  async function control(op, config) {
    if (controlling.current) return
    controlling.current = true
    setPending(true)
    setError('')
    try {
      const action = op === 'start' ? { op, config } : { op, generation }
      const result = await invoke('journal_action', { epoch, action })
      setGrant(result)
      setRefresh(n => n + 1)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : 'Could not change journal access.')
    } finally {
      controlling.current = false
      setPending(false)
    }
  }

  return { session, running, pending, error, control }
}
