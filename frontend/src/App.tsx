import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, Navigate, Route, Routes, useNavigate, useParams } from 'react-router-dom'
import { FindingsTable } from './components/dashboard/FindingsTable'
import { ModuleBreakdown } from './components/dashboard/ModuleBreakdown'
import { SeverityDonut } from './components/dashboard/SeverityDonut'
import { StatsBar } from './components/dashboard/StatsBar'
import { FindingDetail } from './components/findings/FindingDetail'
import { LiveFeed } from './components/scan/LiveFeed'
import { ScanConfig } from './components/scan/ScanConfig'
import { ScanProgress } from './components/scan/ScanProgress'
import { useScan } from './hooks/useScan'
import { useWebSocket } from './hooks/useWebSocket'
import { useFindingsStore } from './store/findingsStore'
import { useScanStore } from './store/scanStore'
import type { ScanStartRequest, WsEvent } from './types/scan'

const App = (): JSX.Element => {
  return (
    <div className="min-h-screen bg-bgPrimary text-textPrimary">
      <header className="border-b border-borderColor bg-bgSecondary">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
          <Link to="/" className="text-xl font-semibold text-accent no-underline">
            VaultScan Core
          </Link>
          <p className="text-xs text-textSecondary">Deterministic local security scanning</p>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6">
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/scan/:scanId/live" element={<LivePage />} />
          <Route path="/scan/:scanId/dashboard" element={<DashboardPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  )
}

const HomePage = (): JSX.Element => {
  const navigate = useNavigate()
  const { loading, error, startScan, fetchScans } = useScan()
  const { recentScans, setRecentScans, setCurrentScan, resetLive } = useScanStore()

  useEffect(() => {
    const loadScans = async (): Promise<void> => {
      const scans = await fetchScans()
      setRecentScans(scans)
    }
    void loadScans()
  }, [fetchScans, setRecentScans])

  const handleStart = useCallback(
    async (payload: ScanStartRequest): Promise<void> => {
      resetLive()
      const scan = await startScan(payload)
      setCurrentScan(scan)
      navigate(`/scan/${scan.id}/live`)
    },
    [navigate, resetLive, setCurrentScan, startScan],
  )

  return (
    <div className="space-y-6">
      <ScanConfig onStart={handleStart} disabled={loading} />

      <section className="card p-5">
        <h2 className="mb-3 text-xl font-semibold">Recent Scans</h2>
        {error ? <p className="mb-2 text-sm text-critical">{error}</p> : null}

        {recentScans.length === 0 ? (
          <p className="text-sm text-textSecondary">No scans yet — start your first one above.</p>
        ) : (
          <div className="space-y-2">
            {recentScans.map((scan) => (
              <div key={scan.id} className="flex flex-wrap items-center justify-between rounded border border-borderColor bg-bgTertiary p-3">
                <div>
                  <p className="font-medium">{scan.id}</p>
                  <p className="text-xs text-textSecondary">{scan.codebase_path}</p>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-xs text-textSecondary">{scan.status}</span>
                  <Link className="button no-underline" to={`/scan/${scan.id}/dashboard`}>
                    Open
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}

const LivePage = (): JSX.Element => {
  const params = useParams<{ scanId: string }>()
  const scanId = params.scanId ?? ''
  const navigate = useNavigate()
  const { fetchScan, loading, error } = useScan()
  const { currentScan, setCurrentScan, liveEvents, moduleProgress, pushEvent } = useScanStore()

  const onEvent = useCallback(
    (event: WsEvent): void => {
      pushEvent(event)
    },
    [pushEvent],
  )

  const { connected, error: wsError } = useWebSocket(scanId, onEvent)

  useEffect(() => {
    if (!scanId) return

    const poll = async (): Promise<void> => {
      const scan = await fetchScan(scanId)
      setCurrentScan(scan)
    }

    void poll()
    const id = window.setInterval(() => {
      void poll()
    }, 2000)

    return () => {
      window.clearInterval(id)
    }
  }, [fetchScan, scanId, setCurrentScan])

  if (!scanId) {
    return <p className="text-critical">Missing scan id</p>
  }

  return (
    <div className="space-y-4">
      <div className="card flex flex-wrap items-center justify-between p-4">
        <div>
          <h2 className="text-xl font-semibold">Live Scan — {scanId}</h2>
          <p className="text-sm text-textSecondary">
            Status: {currentScan?.status ?? 'loading'} | WS: {connected ? 'connected' : 'disconnected'}
          </p>
        </div>
        <div className="flex gap-2">
          <button className="button" disabled={currentScan?.status !== 'complete'} onClick={() => navigate(`/scan/${scanId}/dashboard`)}>
            Go to Dashboard
          </button>
        </div>
      </div>

      {loading ? <p className="text-sm text-textSecondary">Loading scan status...</p> : null}
      {error ? <p className="text-sm text-critical">{error}</p> : null}
      {wsError ? <p className="text-sm text-critical">{wsError}</p> : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-5">
        <div className="lg:col-span-2">
          <LiveFeed events={liveEvents} />
        </div>
        <div className="lg:col-span-3">
          <ScanProgress moduleProgress={moduleProgress} events={liveEvents} />
        </div>
      </div>
    </div>
  )
}

const DashboardPage = (): JSX.Element => {
  const params = useParams<{ scanId: string }>()
  const scanId = params.scanId ?? ''
  const { fetchFindings, fetchScan, downloadReport } = useScan()
  const { findings, setFindings, selectedFinding, setSelectedFinding } = useFindingsStore()
  const [scanStatus, setScanStatus] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState<string | null>(null)
  const [scan, setScan] = useState<ReturnType<typeof useScanStore.getState>['currentScan']>(null)

  useEffect(() => {
    if (!scanId) {
      setScanStatus('error')
      setError('Scan id is missing')
      return
    }

    const load = async (): Promise<void> => {
      try {
        const [scanResult, findingsResult] = await Promise.all([fetchScan(scanId), fetchFindings(scanId)])
        setScan(scanResult)
        setFindings(findingsResult)
        setScanStatus('ready')
      } catch (err) {
        setScanStatus('error')
        setError(err instanceof Error ? err.message : 'Failed to load dashboard data')
      }
    }

    void load()
  }, [fetchFindings, fetchScan, scanId, setFindings])

  const summary = useMemo(() => findings.length, [findings])

  if (scanStatus === 'loading') {
    return <p className="text-textSecondary">Loading dashboard...</p>
  }

  if (scanStatus === 'error' || scan === null) {
    return <p className="text-critical">{error ?? 'Unable to load dashboard'}</p>
  }

  return (
    <div className="space-y-4">
      <div className="card flex flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <h2 className="text-xl font-semibold">Dashboard — {scan.id}</h2>
          <p className="text-sm text-textSecondary">Total findings: {summary}</p>
        </div>
        <div className="flex gap-2">
          <button className="button" onClick={() => downloadReport(scan.id, 'html')}>
            Download HTML
          </button>
          <button className="button" onClick={() => downloadReport(scan.id, 'sarif')}>
            Download SARIF
          </button>
        </div>
      </div>

      <StatsBar scan={scan} findings={findings} />

      {findings.length === 0 ? (
        <div className="card p-4 text-sm text-textSecondary">No findings found for this scan.</div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SeverityDonut findings={findings} />
            <ModuleBreakdown findings={findings} />
          </div>
          <FindingsTable findings={findings} onSelect={setSelectedFinding} />
        </>
      )}

      <FindingDetail finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  )
}

export default App
