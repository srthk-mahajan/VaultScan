import type { WsEvent } from '../../types/scan'
import type { ModuleProgressState } from '../../store/scanStore'

interface ScanProgressProps {
  moduleProgress: Record<string, ModuleProgressState>
  events: WsEvent[]
}

const statusIcon = (status: ModuleProgressState['status']): string => {
  if (status === 'running') return '⏳'
  if (status === 'complete') return '✅'
  return '•'
}

export const ScanProgress = ({ moduleProgress, events }: ScanProgressProps): JSX.Element => {
  const counters = events.reduce(
    (acc, evt) => {
      if (evt.type !== 'finding_discovered') return acc
      const sev = evt.data.severity
      if (sev === 'CRITICAL') acc.CRITICAL += 1
      if (sev === 'HIGH') acc.HIGH += 1
      if (sev === 'MEDIUM') acc.MEDIUM += 1
      if (sev === 'LOW') acc.LOW += 1
      if (sev === 'INFO') acc.INFO += 1
      return acc
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
  )

  return (
    <div className="space-y-4">
      <div className="card p-4">
        <h3 className="mb-3 text-lg font-semibold">Module Progress</h3>
        <div className="space-y-2">
          {Object.entries(moduleProgress).map(([name, state]) => (
            <div key={name} className="flex items-center justify-between rounded border border-borderColor bg-bgTertiary px-3 py-2">
              <span>
                {statusIcon(state.status)} {name}
              </span>
              <span className="text-sm text-textSecondary">{state.findings} findings</span>
            </div>
          ))}
        </div>
      </div>

      <div className="card p-4">
        <h3 className="mb-3 text-lg font-semibold">Live Severity Counters</h3>
        <div className="grid grid-cols-5 gap-2 text-center text-sm">
          {Object.entries(counters).map(([key, value]) => (
            <div key={key} className="rounded border border-borderColor bg-bgTertiary p-2">
              <div className="font-semibold">{value}</div>
              <div className="text-xs text-textSecondary">{key}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
