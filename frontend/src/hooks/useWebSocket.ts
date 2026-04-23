import { useEffect, useRef, useState } from 'react'
import { wsPath } from '../lib/config'
import type { WsEvent } from '../types/scan'

interface UseWebSocketResult {
  connected: boolean
  error: string | null
}

export const useWebSocket = (scanId: string, onEvent: (event: WsEvent) => void): UseWebSocketResult => {
  const wsRef = useRef<WebSocket | null>(null)
  const [connected, setConnected] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!scanId) {
      return
    }

    const socket = new WebSocket(wsPath(scanId))
    wsRef.current = socket

    socket.onopen = () => {
      setConnected(true)
      setError(null)
      socket.send('subscribe')
    }

    socket.onmessage = (messageEvent) => {
      try {
        const parsed = JSON.parse(messageEvent.data as string) as WsEvent
        onEvent(parsed)
      } catch {
        // Ignore invalid server events
      }
    }

    socket.onerror = () => {
      setError('WebSocket error')
    }

    socket.onclose = () => {
      setConnected(false)
    }

    return () => {
      socket.close()
    }
  }, [scanId, onEvent])

  return { connected, error }
}
