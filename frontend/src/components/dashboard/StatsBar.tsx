import type { Finding } from '../../types/findings'
import type { ScanSession } from '../../types/scan'

interface StatsBarProps {
  scan: ScanSession
  findings: Finding[]
}

export const StatsBar = ({ scan, findings }: StatsBarProps): JSX.Element => {
  const counts = findings.reduce(
    (acc, finding) => {
      acc[finding.severity] += 1
      return acc
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
  )

  const durationSeconds = scan.completed_at
    ? Math.max(1, Math.floor((new Date(scan.completed_at).getTime() - new Date(scan.started_at).getTime()) / 1000))
    : 0

  const files = new Set(findings.map((finding) => finding.file_path ?? '')).size

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-7">
      <Stat title="Total" value={findings.length} />
      <Stat title="Critical" value={counts.CRITICAL} />
      <Stat title="High" value={counts.HIGH} />
      <Stat title="Medium" value={counts.MEDIUM} />
      <Stat title="Low" value={counts.LOW} />
      <Stat title="Files" value={files} />
      <Stat title="Duration" value={`${durationSeconds}s`} />
    </div>
  )
}

const Stat = ({ title, value }: { title: string; value: number | string }): JSX.Element => (
  <div className="card p-3">
    <p className="text-xs uppercase tracking-wide text-textSecondary">{title}</p>
    <p className="text-xl font-semibold">{value}</p>
  </div>
)
