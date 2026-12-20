import type { Threat } from '../../types'



interface RecentThreatsProps {
  threats: Threat[]

}

function RecentThreats({ threats }: RecentThreatsProps) {

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm text-slate-400">
        <thead className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-500">
          <tr>
            <th className="px-4 py-3 font-medium">Threat</th>
            <th className="px-4 py-3 font-medium">Type</th>
            <th className="px-4 py-3 font-medium">Source</th>
            <th className="px-4 py-3 font-medium">Severity</th>
            <th className="px-4 py-3 font-medium">Date Added</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {threats.map((threat) => {
            return (
              <tr key={threat.id} className="transition-colors hover:bg-slate-800/50">
                <td className="px-4 py-4">{threat.title}</td>
                <td className="px-4 py-4">{threat.threat_type}</td>
                <td className="px-4 py-4">{threat.source}</td>
                <td className="px-4 py-4">
                  <span
                    className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                    threat.severity === 'critical'
                    ? 'bg-red-500/10 text-red-400'
                    : threat.severity === 'high'
                    ? 'bg-orange-500/10 text-orange-400'
                    : threat.severity === 'medium'
                    ? 'bg-yellow-500/10 text-yellow-400'
                    : 'bg-green-500/10 text-green-400'
    }`}
  >
    {threat.severity}
  </span>
</td>
                <td className="px-4 py-4">{threat.date_added ?? 'Unknown'}</td>
              </tr>
             )
             })}
</tbody>
                
      </table>
    </div>

  )

}

export default RecentThreats
