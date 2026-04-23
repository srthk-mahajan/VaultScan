import { useEffect, useState } from 'react'
import type { ModuleName } from '../../types/findings'
import type { ScanStartRequest } from '../../types/scan'
import { API_URL } from '../../lib/config'

interface ScanConfigProps {
  onStart: (payload: ScanStartRequest) => Promise<void>
  disabled?: boolean
}

const DEFAULT_MODULES: ModuleName[] = ['SAST', 'SECRETS', 'SCA', 'MISCONFIG']

export const ScanConfig = ({ onStart, disabled = false }: ScanConfigProps): JSX.Element => {
  const [codebasePath, setCodebasePath] = useState('/scan_target/my-project')
  const [enabled, setEnabled] = useState<Record<ModuleName, boolean>>({
    SAST: true,
    SECRETS: true,
    SCA: true,
    MISCONFIG: true,
    HARDENING: false,
  })
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [ready, setReady] = useState<boolean | null>(null)

  useEffect(() => {
    const loadReady = async (): Promise<void> => {
      try {
        const res = await fetch(`${API_URL}/ready`)
        setReady(res.ok)
      } catch {
        setReady(false)
      }
    }
    void loadReady()
  }, [])

  const modulesEnabled = DEFAULT_MODULES.filter((module) => enabled[module])

  const handleStart = async (): Promise<void> => {
    try {
      setSubmitting(true)
      setError(null)
      await onStart({ codebase_path: codebasePath, modules_enabled: modulesEnabled })
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to start scan'
      setError(message)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="card space-y-4 p-5">
      <h2 className="text-xl font-semibold">Scan Setup</h2>

      <label className="block">
        <span className="mb-2 block text-sm font-medium">Path inside container (e.g. /scan_target/my-project)</span>
        <input className="input" value={codebasePath} onChange={(event) => setCodebasePath(event.target.value)} />
        <p className="mt-2 text-xs text-textSecondary">
          Copy your project first: docker cp ./myapp vaultscan-backend-1:/scan_target/myapp
        </p>
      </label>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {DEFAULT_MODULES.map((module) => (
          <label key={module} className="card flex items-center gap-2 p-3 text-sm">
            <input
              type="checkbox"
              checked={enabled[module]}
              onChange={(event) => setEnabled((prev) => ({ ...prev, [module]: event.target.checked }))}
            />
            {module}
          </label>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button className="button" onClick={() => void handleStart()} disabled={disabled || submitting || !ready}>
          {submitting ? 'Starting...' : 'Start Scan'}
        </button>
        <p className="text-xs text-textSecondary">
          Backend readiness: {ready === null ? 'checking...' : ready ? 'ready' : 'not ready'}
        </p>
      </div>

      {error ? <p className="text-sm text-critical">{error}</p> : null}
    </section>
  )
}
