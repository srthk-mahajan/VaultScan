import type { Severity } from '../../types/findings'

const colorMap: Record<Severity, string> = {
  CRITICAL: 'bg-red-600/20 text-red-400 border-red-500/40',
  HIGH: 'bg-orange-600/20 text-orange-300 border-orange-500/40',
  MEDIUM: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
  LOW: 'bg-blue-500/20 text-blue-300 border-blue-500/40',
  INFO: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
}

interface SeverityBadgeProps {
  severity: Severity
}

export const SeverityBadge = ({ severity }: SeverityBadgeProps): JSX.Element => {
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-semibold ${colorMap[severity]}`}>
      {severity}
    </span>
  )
}
