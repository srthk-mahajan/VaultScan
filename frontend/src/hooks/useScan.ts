import { useCallback, useState } from 'react'
import { apiPath } from '../lib/config'
import type { Finding } from '../types/findings'
import type { ScanSession, ScanStartRequest } from '../types/scan'

interface UseScanResult {
  loading: boolean
  error: string | null
  startScan: (payload: ScanStartRequest) => Promise<ScanSession>
  fetchScan: (scanId: string) => Promise<ScanSession>
  fetchScans: () => Promise<ScanSession[]>
  fetchFindings: (scanId: string) => Promise<Finding[]>
  downloadReport: (scanId: string, format: 'html' | 'sarif') => void
}

export const useScan = (): UseScanResult => {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const request = useCallback(async <T,>(input: RequestInfo, init?: RequestInit): Promise<T> => {
    setLoading(true)
    setError(null)
    try {
      const response = await fetch(input, init)
      if (!response.ok) {
        const text = await response.text()
        throw new Error(text || `Request failed (${response.status})`)
      }
      return (await response.json()) as T
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unknown request error'
      setError(message)
      throw err
    } finally {
      setLoading(false)
    }
  }, [])

  const startScan = useCallback(
    async (payload: ScanStartRequest): Promise<ScanSession> =>
      request<ScanSession>(apiPath('/scan/start'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }),
    [request],
  )

  const fetchScan = useCallback(
    async (scanId: string): Promise<ScanSession> => request<ScanSession>(apiPath(`/scan/${scanId}`)),
    [request],
  )

  const fetchScans = useCallback(async (): Promise<ScanSession[]> => request<ScanSession[]>(apiPath('/scan')), [request])

  const fetchFindings = useCallback(
    async (scanId: string): Promise<Finding[]> => request<Finding[]>(apiPath(`/findings/${scanId}`)),
    [request],
  )

  const downloadReport = useCallback((scanId: string, format: 'html' | 'sarif'): void => {
    window.open(apiPath(`/report/${scanId}/${format}`), '_blank', 'noopener,noreferrer')
  }, [])

  return {
    loading,
    error,
    startScan,
    fetchScan,
    fetchScans,
    fetchFindings,
    downloadReport,
  }
}
