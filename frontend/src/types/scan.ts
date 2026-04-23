import type { ModuleName } from './findings'

export type ScanStatus = 'pending' | 'running' | 'complete' | 'error'

export interface ScanSession {
  id: string
  status: ScanStatus
  codebase_path: string
  modules_enabled: ModuleName[]
  started_at: string
  completed_at: string | null
  total_findings: number
  critical_count: number
  high_count: number
}

export interface ScanStartRequest {
  codebase_path: string
  modules_enabled: ModuleName[]
}

export type WsEventType =
  | 'module_started'
  | 'module_complete'
  | 'finding_discovered'
  | 'scan_complete'
  | 'warning'
  | 'error'

export interface WsEvent {
  type: WsEventType
  timestamp: string
  scan_id: string
  data: Record<string, string | number | boolean | null>
}
