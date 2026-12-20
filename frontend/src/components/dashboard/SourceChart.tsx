import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  
} from 'recharts'
 
const data = [
  { source: 'CISA', threats: 4500 },
  { source: 'AbuseIPDB', threats: 3800 },
  { source: 'URLhaus', threats: 2724 },
]

function SourceChart() {
  return (
    <ResponsiveContainer width="100%" height={280}>
      
      <BarChart data={data}>
        <XAxis dataKey="source" />
        <YAxis />
        <Bar dataKey="threats" />

        
        <CartesianGrid strokeDasharray="3 3" />
        <Tooltip />
      </BarChart> 

    </ResponsiveContainer>

  )

}

export default SourceChart
