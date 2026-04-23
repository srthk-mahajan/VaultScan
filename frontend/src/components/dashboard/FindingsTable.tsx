import { useMemo, useState } from 'react'
import type { Finding, ModuleName, Severity } from '../../types/findings'
import { SeverityBadge } from '../findings/SeverityBadge'

interface FindingsTableProps {
  findings: Finding[]
  onSelect: (finding: Finding) => void
}

type SortKey = 'severity' | 'title' | 'module' | 'file_path' | 'line_number' | 'cwe_id'

export const FindingsTable = ({ findings, onSelect }: FindingsTableProps): JSX.Element => {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL')
  const [moduleFilter, setModuleFilter] = useState<ModuleName | 'ALL'>('ALL')
  const [query, setQuery] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('severity')
  const [descending, setDescending] = useState(false)

  const filtered = useMemo(() => {
    const severityOrder: Record<Severity, number> = {
      CRITICAL: 5,
      HIGH: 4,
      MEDIUM: 3,
      LOW: 2,
      INFO: 1,
    }

    return findings
      .filter((item) => (severityFilter === 'ALL' ? true : item.severity === severityFilter))
      .filter((item) => (moduleFilter === 'ALL' ? true : item.module === moduleFilter))
      .filter((item) => {
        const hay = `${item.title} ${item.description} ${item.file_path ?? ''}`.toLowerCase()
        return hay.includes(query.toLowerCase())
      })
      .sort((a, b) => {
        let order = 0
        if (sortKey === 'severity') {
          order = severityOrder[a.severity] - severityOrder[b.severity]
        } else {
          const left = String(a[sortKey] ?? '')
          const right = String(b[sortKey] ?? '')
          order = left.localeCompare(right)
        }
        return descending ? order * -1 : order
      })
  }, [findings, severityFilter, moduleFilter, query, sortKey, descending])

  if (findings.length === 0) {
    return <div className="card p-4 text-sm text-textSecondary">No findings found for this scan.</div>
  }

  const setSort = (key: SortKey): void => {
    if (sortKey === key) {
      setDescending((prev) => !prev)
      return
    }
    setSortKey(key)
    setDescending(false)
  }

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-wrap gap-2 border-b border-borderColor p-3">
        <input
          className="input max-w-sm"
          placeholder="Search findings..."
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select className="input max-w-40" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}>
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="INFO">Info</option>
        </select>
        <select className="input max-w-40" value={moduleFilter} onChange={(e) => setModuleFilter(e.target.value as ModuleName | 'ALL')}>
          <option value="ALL">All Modules</option>
          <option value="SAST">SAST</option>
          <option value="SECRETS">Secrets</option>
          <option value="SCA">SCA</option>
          <option value="MISCONFIG">Misconfig</option>
        </select>
      </div>

      <div className="overflow-auto">
        <table className="min-w-full text-sm">
          <thead className="bg-bgTertiary">
            <tr>
              <HeaderCell label="Severity" onClick={() => setSort('severity')} />
              <HeaderCell label="Title" onClick={() => setSort('title')} />
              <HeaderCell label="Module" onClick={() => setSort('module')} />
              <HeaderCell label="File:Line" onClick={() => setSort('file_path')} />
              <HeaderCell label="CWE" onClick={() => setSort('cwe_id')} />
              <th className="px-3 py-2 text-left">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((finding) => (
              <tr key={finding.id} className="border-t border-borderColor">
                <td className="px-3 py-2">
                  <SeverityBadge severity={finding.severity} />
                </td>
                <td className="px-3 py-2">{finding.title}</td>
                <td className="px-3 py-2">{finding.module}</td>
                <td className="px-3 py-2">
                  {finding.file_path ?? '-'}
                  {finding.line_number ? `:${finding.line_number}` : ''}
                </td>
                <td className="px-3 py-2">{finding.cwe_id ?? '-'}</td>
                <td className="px-3 py-2">
                  <button className="button" onClick={() => onSelect(finding)}>
                    View
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

const HeaderCell = ({ label, onClick }: { label: string; onClick: () => void }): JSX.Element => (
  <th className="cursor-pointer px-3 py-2 text-left" onClick={onClick}>
    {label}
  </th>
)
