import type { Config } from 'tailwindcss'

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bgPrimary: '#0D1117',
        bgSecondary: '#161B22',
        bgTertiary: '#21262D',
        borderColor: '#30363D',
        textPrimary: '#E6EDF3',
        textSecondary: '#8B949E',
        accent: '#58A6FF',
        critical: '#FF4444',
        high: '#FF8C00',
        medium: '#FFD700',
        low: '#4A9EFF',
        info: '#8B949E',
        success: '#3FB950',
      },
      fontFamily: {
        sans: ['Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
    },
  },
  plugins: [],
} satisfies Config
