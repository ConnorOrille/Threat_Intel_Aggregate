interface StatCardProps {
  title: string
  value: number
  description: string
}

function StatCard({ title, value, description} : StatCardProps){
  return (
    <div>
      <h2>{title}</h2>
      <p>{value}</p>
      <p>{description}</p>
    </div>
  )
}

export default StatCard
