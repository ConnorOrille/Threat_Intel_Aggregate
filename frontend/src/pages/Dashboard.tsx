import StatCard from '../components/dashboard/StatCard'
import ChartCard from '../components/dashboard/ChartCard'
import SeverityChart from '../components/dashboard/SeverityChart'
import SourceChart from '../components/dashboard/SourceChart'
import RecentThreats from '../components/dashboard/RecentThreats'

function Dashboard() {
  return (
    <div className="space-y-8">

      {/* Dashboard heading */}
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Threat Intelligence Dashboard
        </h1>

        <p className="mt-2 text-sm text-slate-400">
          Overview of your collected threat intelligence and connected sources.
        </p>
      </div>

      {/* Statistics grid */}
      <section>
        <div className="grid grid-cols-1 gap-6 sm:grid-cols-2">

          <StatCard
            title="Total Threats"
            value={11024}
            description="Tracked threats"
          />

          <StatCard
            title="Active Sources"
            value={3}
            description="Connected feeds"
          />
          <StatCard
            title="Critical Threats"
            value={0}
            description="Critical severity"
          />

          <StatCard
            title="Threats Today"
            value={0}
            description="Collected in the last 24 hours"
            />

        </div>
      </section>
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ChartCard
          title="Threat Severity Distribution"
          description="Breakdown of threats by severity level"
         >
          <SeverityChart />
        </ChartCard>
          <ChartCard
             title="Threats by Source"
             description="Threat distribution across connected feeds"
             >
         <SourceChart />
         </ChartCard>
      </section>
      <section>
        <ChartCard
         title="Recent Threats"
         description="Latest threats collected by your feeds"
         >
          <RecentThreats threats={[]} />
        </ChartCard>
      </section>

    </div>
  )
}

export default Dashboard
