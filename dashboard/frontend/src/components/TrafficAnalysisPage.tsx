import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts'
import { DetectionRecord, StatsData } from '../types/ids'

interface TrafficAnalysisPageProps {
  stats: StatsData | null
  history: DetectionRecord[]
}

const COLORS = ['#7357E8', '#20BFA9', '#38BDF8', '#FFAA55', '#FF7777', '#9867F5']

export function TrafficAnalysisPage({ stats, history }: TrafficAnalysisPageProps) {
  const protocolCounts = history.reduce<Record<string, number>>((acc, r) => {
    const p = r.protocol || 'TCP'
    acc[p] = (acc[p] || 0) + 1
    return acc
  }, {})

  const protocolData = Object.entries(protocolCounts).map(([name, value]) => ({
    name,
    value,
  }))

  const categoryData = Object.entries(stats?.attacks_by_category || {}).map(
    ([name, count]) => ({ name, count })
  )

  const severityData = Object.entries(stats?.attacks_by_severity || {}).map(
    ([name, count]) => ({
      name: name.charAt(0).toUpperCase() + name.slice(1),
      count,
    })
  )

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Protocol Distribution */}
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm">
          <h3 className="text-base font-semibold text-[#25243A] mb-1">
            Protocol Distribution
          </h3>
          <p className="text-xs text-[#85849A] mb-4">
            Observed protocols across analyzed flows
          </p>
          {protocolData.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-xs text-[#85849A]">
              Analyze flows in Live Detection to populate protocol statistics.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={protocolData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="45%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={4}
                  >
                    {protocolData.map((_, idx) => (
                      <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Attack Category Distribution */}
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm">
          <h3 className="text-base font-semibold text-[#25243A] mb-1">
            Attack Category Breakdown
          </h3>
          <p className="text-xs text-[#85849A] mb-4">
            Grouped by threat family
          </p>
          {categoryData.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-xs text-[#85849A]">
              No attack categories recorded yet.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#EDE8FF" />
                  <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#85849A' }} />
                  <YAxis tick={{ fontSize: 11, fill: '#85849A' }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#20BFA9" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Severity Breakdown */}
      <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm">
        <h3 className="text-base font-semibold text-[#25243A] mb-1">
          Severity Distribution
        </h3>
        <p className="text-xs text-[#85849A] mb-4">
          Alert volume by severity level
        </p>
        {severityData.length === 0 ? (
          <div className="h-56 flex items-center justify-center text-xs text-[#85849A]">
            No severity data available yet.
          </div>
        ) : (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#EDE8FF" />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#85849A' }} />
                <YAxis tick={{ fontSize: 11, fill: '#85849A' }} />
                <Tooltip />
                <Bar dataKey="count" fill="#9867F5" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  )
}
