import { useState } from 'react'
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  Cpu,
  Trash2,
  Filter,
} from 'lucide-react'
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

export interface StatsData {
  total_predictions?: number
  attack_predictions?: number
  benign_predictions?: number
  attacks_by_type?: Record<string, number>
  attacks_by_severity?: Record<string, number>
  attacks_by_category?: Record<string, number>
  avg_confidence?: number
  uptime_seconds?: number
}

export interface AlertItem {
  id?: string
  timestamp?: string
  attack_type: string
  severity: string
  confidence: number
  source_ip?: string
  destination_ip?: string
}

interface OverviewTabProps {
  stats: StatsData | null
  alerts: AlertItem[]
  modelInfo: any
  onClearAlerts: () => void
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#ef4444',
  medium: '#f59e0b',
  low: '#3b82f6',
  benign: '#10b981',
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-red-100 text-red-800 border-red-200',
  high: 'bg-rose-100 text-rose-800 border-rose-200',
  medium: 'bg-amber-100 text-amber-800 border-amber-200',
  low: 'bg-blue-100 text-blue-800 border-blue-200',
  benign: 'bg-emerald-100 text-emerald-800 border-emerald-200',
}

export function OverviewTab({
  stats,
  alerts,
  modelInfo,
  onClearAlerts,
}: OverviewTabProps) {
  const [severityFilter, setSeverityFilter] = useState<string>('all')

  const totalFlows = stats?.total_predictions ?? 0
  const totalAttacks = stats?.attack_predictions ?? 0
  const benignFlows = stats?.benign_predictions ?? Math.max(0, totalFlows - totalAttacks)
  const detectionRate =
    totalFlows > 0 ? ((totalAttacks / totalFlows) * 100).toFixed(1) : '0.0'

  const attackTypeData = Object.entries(stats?.attacks_by_type || {})
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8)

  const severityData = Object.entries(stats?.attacks_by_severity || {}).map(
    ([name, value]) => ({
      name: name.charAt(0).toUpperCase() + name.slice(1),
      value,
      color: SEVERITY_COLORS[name.toLowerCase()] || '#64748b',
    })
  )

  const filteredAlerts =
    severityFilter === 'all'
      ? alerts
      : alerts.filter(
          (a) => a.severity?.toLowerCase() === severityFilter.toLowerCase()
        )

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Total Flows Analyzed
            </span>
            <div className="p-2 bg-indigo-50 text-indigo-600 rounded-lg">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900">
            {totalFlows.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Real-time & simulated traffic
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Attacks Detected
            </span>
            <div className="p-2 bg-rose-50 text-rose-600 rounded-lg">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <p className="mt-3 text-2xl font-bold text-rose-600">
            {totalAttacks.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Across {Object.keys(stats?.attacks_by_type || {}).length} attack
            types
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Threat Ratio
            </span>
            <div className="p-2 bg-emerald-50 text-emerald-600 rounded-lg">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900">
            {detectionRate}%
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {benignFlows.toLocaleString()} benign flows
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Active Model
            </span>
            <div className="p-2 bg-amber-50 text-amber-600 rounded-lg">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900 truncate">
            {modelInfo?.model_type || 'XGBoost'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {modelInfo?.n_features || 63} features •{' '}
            {modelInfo?.classes?.length || 15} classes
          </p>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <h3 className="text-base font-semibold text-slate-900 mb-4">
            Detected Attacks by Type
          </h3>
          {attackTypeData.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-sm text-slate-400">
              No attack data yet. Run the simulator to replay labeled test flows.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={attackTypeData}
                  margin={{ top: 5, right: 16, left: 0, bottom: 20 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis
                    dataKey="name"
                    tick={{ fontSize: 11, fill: '#64748b' }}
                    interval={0}
                    angle={-20}
                    textAnchor="end"
                  />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#ffffff',
                      borderColor: '#e2e8f0',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#4f46e5" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <h3 className="text-base font-semibold text-slate-900 mb-4">
            Severity Distribution
          </h3>
          {severityData.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-sm text-slate-400">
              No severity data available.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="45%"
                    innerRadius={48}
                    outerRadius={76}
                    paddingAngle={3}
                  >
                    {severityData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#ffffff',
                      borderColor: '#e2e8f0',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Recent Alerts Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-semibold text-slate-900">
            Recent Security Alerts ({filteredAlerts.length})
          </h3>
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1.5 text-xs text-slate-500">
              <Filter className="w-3.5 h-3.5" />
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="border border-slate-200 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <button
              onClick={onClearAlerts}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
              <tr>
                <th className="px-5 py-3 font-medium">Attack Type</th>
                <th className="px-5 py-3 font-medium">Severity</th>
                <th className="px-5 py-3 font-medium">Confidence</th>
                <th className="px-5 py-3 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredAlerts.length === 0 ? (
                <tr>
                  <td
                    colSpan={4}
                    className="px-5 py-8 text-center text-slate-400 text-sm"
                  >
                    No alerts matching the current filter.
                  </td>
                </tr>
              ) : (
                filteredAlerts.slice(0, 20).map((alert, idx) => {
                  const sev = (alert.severity || 'medium').toLowerCase()
                  return (
                    <tr key={alert.id || idx} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-medium text-slate-900">
                        {alert.attack_type}
                      </td>
                      <td className="px-5 py-3">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border capitalize ${
                            SEVERITY_BADGE[sev] ||
                            'bg-slate-100 text-slate-700 border-slate-200'
                          }`}
                        >
                          {sev}
                        </span>
                      </td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-700">
                        {(alert.confidence * 100).toFixed(1)}%
                      </td>
                      <td className="px-5 py-3 text-xs text-slate-500">
                        {alert.timestamp
                          ? new Date(alert.timestamp).toLocaleTimeString()
                          : 'Just now'}
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
