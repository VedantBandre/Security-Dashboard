import { invoke } from '@tauri-apps/api/core'
import { useEffect, useState } from 'react'

export function useLocalRead(epoch, request, refresh = 0) {
  const [reading, setReading] = useState(null)

  useEffect(() => {
    if (!request) return
    let active = true
    invoke('read_local', { epoch, request }).then(
      data => { if (active) setReading({ epoch, request, refresh, data }) },
      reason => {
        if (active) setReading({
          epoch, request, refresh,
          error: typeof reason === 'string' ? reason : 'Could not load this view.',
        })
      },
    )
    return () => { active = false }
  }, [epoch, request, refresh])

  if (!request) return {}
  if (reading?.epoch !== epoch || reading.request !== request) return { loading: true }
  return { ...reading, loading: reading.refresh !== refresh && !reading.data }
}
