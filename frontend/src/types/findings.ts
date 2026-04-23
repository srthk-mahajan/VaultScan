export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export type ModuleName = 'SAST' | 'SECRETS' | 'SCA' | 'MISCONFIG' | 'HARDENING'

export interface Finding {
  id: string
  scan_id: string
  title: string
  description: string
  severity: Severity
  module: ModuleName
  cwe_id: string | null
  file_path: string | null
  line_number: number | null
  code_snippet: string | null
  evidence: string
  remediation: string
  created_at: string
  entropy_score: number | null
  fixed_version: string | null
}
