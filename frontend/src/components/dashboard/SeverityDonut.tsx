import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import type { Finding } from '../../types/findings'

interface SeverityDonutProps {
  findings: Finding[]
}

const COLORS: Record<string, string> = {
  CRITICAL: '#FF4444',
  HIGH: '#FF8C00',
  MEDIUM: '#FFD700',
  LOW: '#4A9EFF',
  INFO: '#8B949E',
}

export const SeverityDonut = ({ findings }: SeverityDonutProps): JSX.Element => {
  const summary = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((severity) => ({
    name: severity,
    value: findings.filter((item) => item.severity === severity).length,
  }))

  return (
    <div className="card h-80 p-4">
      <h3 className="mb-4 text-lg font-semibold">Severity Donut</h3>
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={summary} dataKey="value" nameKey="name" innerRadius={70} outerRadius={100} paddingAngle={3}>
            {summary.map((entry) => (
              <Cell key={entry.name} fill={COLORS[entry.name]} />
            ))}
          </Pie>
          <Tooltip />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}
