interface ChartCardProps {
  title: string
  description: string
  children: React.ReactNode
}

function ChartCard({ title, description, children }: ChartCardProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-sm transition hover:border-slate-700">
      <h2 className="text-sm font-medium text-slate-400">
        {title}
      </h2>

      <p className="mt-2 text-sm text-slate-500">
        {description}
      </p>

      <div className="mt-6">
        {children}
      </div>
    </div>
  )
}

export default ChartCard
