import StatCard from '../components/dashboard/StatCard'

function Dashboard(){
  return (
  <div>
  <h1>Threat Intelligence Dashboard</h1>
  <StatCard 
    title="Total Threats"
    value={11024}
    description="Tracked Threats"
  />
  <StatCard
    title="Active Sources"
    value={3}
    description="Connected feeds"
  />

  </div>
  )
}

export default Dashboard
