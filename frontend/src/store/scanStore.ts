import { create } from 'zustand'
import type { ScanSession, WsEvent } from '../types/scan'

export interface ModuleProgressState {
  status: 'idle' | 'running' | 'complete'
  findings: number
}

interface ScanStoreState {
  currentScan: ScanSession | null
  recentScans: ScanSession[]
  liveEvents: WsEvent[]
  moduleProgress: Record<string, ModuleProgressState>
  setCurrentScan: (scan: ScanSession | null) => void
  setRecentScans: (scans: ScanSession[]) => void
  pushEvent: (event: WsEvent) => void
  resetLive: () => void
}

export const useScanStore = create<ScanStoreState>((set) => ({
  currentScan: null,
  recentScans: [],
  liveEvents: [],
  moduleProgress: {
    SAST: { status: 'idle', findings: 0 },
    SECRETS: { status: 'idle', findings: 0 },
    SCA: { status: 'idle', findings: 0 },
    MISCONFIG: { status: 'idle', findings: 0 },
  },
  setCurrentScan: (scan) => set({ currentScan: scan }),
  setRecentScans: (scans) => set({ recentScans: scans }),
  resetLive: () =>
    set({
      liveEvents: [],
      moduleProgress: {
        SAST: { status: 'idle', findings: 0 },
        SECRETS: { status: 'idle', findings: 0 },
        SCA: { status: 'idle', findings: 0 },
        MISCONFIG: { status: 'idle', findings: 0 },
      },
    }),
  pushEvent: (event) =>
    set((state) => {
      const progress = { ...state.moduleProgress }
      const module = typeof event.data.module === 'string' ? event.data.module : undefined

      if (event.type === 'module_started' && module) {
        progress[module] = { status: 'running', findings: progress[module]?.findings ?? 0 }
      }

      if (event.type === 'module_complete' && module) {
        const findings = typeof event.data.findings === 'number' ? event.data.findings : 0
        progress[module] = { status: 'complete', findings }
      }

      if (event.type === 'finding_discovered' && module) {
        const current = progress[module] ?? { status: 'running', findings: 0 }
        progress[module] = { ...current, findings: current.findings + 1 }
      }

      return {
        moduleProgress: progress,
        liveEvents: [...state.liveEvents, event],
      }
    }),
}))
