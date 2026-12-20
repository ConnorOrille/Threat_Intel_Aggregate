
import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'

const data = [
  { name: 'Critical', value: 12 },
  { name: 'High', value: 35 },
  { name: 'Medium', value: 48 },
  { name: 'Low', value: 25 },
]

const COLORS = [
  '#ef4444',
  '#f97316',
  '#eab308',
  '#22c55e',
]

function SeverityChart() {
  return (
    <ResponsiveContainer width="100%" height={280}>
      <PieChart>
        <Pie
          data={data}
          dataKey="value"
          nameKey="name"
          cx="50%"
          cy="50%"
          innerRadius={65}
          outerRadius={100}
          paddingAngle={4}
        >
          {data.map((entry, index) => (
            <Cell
              key={entry.name}
              fill={COLORS[index]}
            />
          ))}
        </Pie>

        <Tooltip />
      </PieChart>
    </ResponsiveContainer>
  )
}

export default SeverityChart

