import type { WsEvent } from '../../types/scan'

interface LiveFeedProps {
  events: WsEvent[]
}

const eventColor = (event: WsEvent): string => {
  if (event.type === 'error') return 'text-red-400'
  if (event.type === 'warning') return 'text-yellow-300'
  if (event.type === 'finding_discovered') {
    const severity = event.data.severity
    if (severity === 'CRITICAL') return 'text-red-400'
    if (severity === 'HIGH') return 'text-orange-300'
    if (severity === 'MEDIUM') return 'text-yellow-300'
    return 'text-blue-300'
  }
  return 'text-accent'
}

const eventText = (event: WsEvent): string => {
  if (event.type === 'module_started') {
    return `[${event.data.module}] module started`
  }
  if (event.type === 'module_complete') {
    return `[${event.data.module}] complete (${String(event.data.findings ?? 0)} findings)`
  }
  if (event.type === 'finding_discovered') {
    return `[${event.data.module}] [${event.data.severity}] ${String(event.data.title)} @ ${String(event.data.file_path)}:${String(event.data.line_number)}`
  }
  if (event.type === 'warning') {
    return `[WARNING] ${String(event.data.message ?? '')}`
  }
  if (event.type === 'error') {
    return `[ERROR] ${String(event.data.message ?? '')}`
  }
  if (event.type === 'scan_complete') {
    return '[SCAN] complete'
  }
  return '[EVENT]'
}

export const LiveFeed = ({ events }: LiveFeedProps): JSX.Element => {
  if (events.length === 0) {
    return <div className="card p-4 font-mono text-sm text-textSecondary">No live events yet. Waiting for module output...</div>
  }

  return (
    <div className="card h-[500px] overflow-y-auto p-4 font-mono text-sm">
      {events.map((event, idx) => (
        <p key={`${event.timestamp}-${idx}`} className={eventColor(event)}>
          {new Date(event.timestamp).toLocaleTimeString()} {eventText(event)}
        </p>
      ))}
    </div>
  )
}
