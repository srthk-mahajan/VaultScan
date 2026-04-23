import { create } from 'zustand'
import type { Finding, ModuleName, Severity } from '../types/findings'

interface FindingsStoreState {
  findings: Finding[]
  selectedFinding: Finding | null
  severityFilter: Severity | 'ALL'
  moduleFilter: ModuleName | 'ALL'
  query: string
  setFindings: (findings: Finding[]) => void
  setSelectedFinding: (finding: Finding | null) => void
  setSeverityFilter: (severity: Severity | 'ALL') => void
  setModuleFilter: (module: ModuleName | 'ALL') => void
  setQuery: (query: string) => void
}

export const useFindingsStore = create<FindingsStoreState>((set) => ({
  findings: [],
  selectedFinding: null,
  severityFilter: 'ALL',
  moduleFilter: 'ALL',
  query: '',
  setFindings: (findings) => set({ findings }),
  setSelectedFinding: (finding) => set({ selectedFinding: finding }),
  setSeverityFilter: (severityFilter) => set({ severityFilter }),
  setModuleFilter: (moduleFilter) => set({ moduleFilter }),
  setQuery: (query) => set({ query }),
}))
