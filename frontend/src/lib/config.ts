const trimSlash = (value: string): string => value.replace(/\/$/, '')

export const API_URL = trimSlash(import.meta.env.VITE_API_URL ?? 'http://localhost:8000')
export const WS_URL = trimSlash(import.meta.env.VITE_WS_URL ?? 'ws://localhost:8000')

export const apiPath = (path: string): string => `${API_URL}${path.startsWith('/') ? path : `/${path}`}`

export const wsPath = (scanId: string): string => {
  const hasWsPath = WS_URL.endsWith('/ws')
  return hasWsPath ? `${WS_URL}/${scanId}` : `${WS_URL}/ws/${scanId}`
}
