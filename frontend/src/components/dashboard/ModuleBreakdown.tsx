import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { Finding } from '../../types/findings'

interface ModuleBreakdownProps {
  findings: Finding[]
}

export const ModuleBreakdown = ({ findings }: ModuleBreakdownProps): JSX.Element => {
  const modules = ['SAST', 'SECRETS', 'SCA', 'MISCONFIG']
  const data = modules.map((name) => ({
    name,
    findings: findings.filter((item) => item.module === name).length,
  }))

  return (
    <div className="card h-80 p-4">
      <h3 className="mb-4 text-lg font-semibold">Module Breakdown</h3>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#30363D" />
          <XAxis dataKey="name" stroke="#8B949E" />
          <YAxis stroke="#8B949E" />
          <Tooltip />
          <Bar dataKey="findings" fill="#58A6FF" radius={[8, 8, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}
