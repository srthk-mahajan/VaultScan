import { CodeSnippet } from './CodeSnippet'
import { SeverityBadge } from './SeverityBadge'
import type { Finding } from '../../types/findings'

interface FindingDetailProps {
  finding: Finding | null
  onClose: () => void
}

const langFromPath = (path: string | null): string => {
  if (!path) return 'text'
  if (path.endsWith('.py')) return 'python'
  if (path.endsWith('.ts') || path.endsWith('.tsx')) return 'typescript'
  if (path.endsWith('.js') || path.endsWith('.jsx')) return 'javascript'
  if (path.endsWith('.php')) return 'php'
  return 'text'
}

export const FindingDetail = ({ finding, onClose }: FindingDetailProps): JSX.Element | null => {
  if (!finding) {
    return null
  }

  return (
    <aside className="fixed right-0 top-0 h-full w-full max-w-xl overflow-y-auto border-l border-borderColor bg-bgSecondary p-5 shadow-2xl">
      <div className="mb-4 flex items-start justify-between">
        <div>
          <div className="mb-2 flex items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span className="rounded border border-borderColor px-2 py-0.5 text-xs text-textSecondary">{finding.module}</span>
            {finding.cwe_id ? (
              <span className="rounded border border-borderColor px-2 py-0.5 text-xs text-textSecondary">{finding.cwe_id}</span>
            ) : null}
          </div>
          <h3 className="text-lg font-semibold">{finding.title}</h3>
        </div>
        <button className="button" onClick={onClose}>
          Close
        </button>
      </div>

      <p className="mb-4 text-sm text-textSecondary">{finding.description}</p>
      <p className="mb-2 text-sm text-textSecondary">
        <strong>Evidence:</strong> {finding.evidence}
      </p>
      <p className="mb-4 text-sm text-textSecondary">
        <strong>Remediation:</strong> {finding.remediation}
      </p>

      {finding.file_path ? (
        <p className="mb-2 text-xs text-textSecondary">
          <strong>File:</strong> {finding.file_path}
          {finding.line_number ? `:${finding.line_number}` : ''}
        </p>
      ) : null}

      {finding.code_snippet ? (
        <div className="mb-4">
          <CodeSnippet
            code={finding.code_snippet}
            language={langFromPath(finding.file_path)}
            highlightLine={finding.line_number ?? undefined}
          />
        </div>
      ) : null}

      <div className="space-y-1 text-sm text-textSecondary">
        {finding.fixed_version ? <p>Fixed version: {finding.fixed_version}</p> : null}
        {typeof finding.entropy_score === 'number' ? <p>Entropy score: {finding.entropy_score.toFixed(2)}</p> : null}
      </div>

      <div className="mt-4 text-sm">
        {finding.cwe_id ? (
          <a href={`https://cwe.mitre.org/data/definitions/${finding.cwe_id.replace('CWE-', '')}.html`} target="_blank" rel="noreferrer">
            CWE Reference
          </a>
        ) : null}
      </div>
    </aside>
  )
}
