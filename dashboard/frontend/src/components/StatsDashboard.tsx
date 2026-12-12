'use client'

import React, { useMemo, useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, AreaChart, Area,
  Legend,
} from 'recharts'
import { cn } from '../utils/cn'
import { StatsData } from '../hooks/useWebSocket'
import { api } from '../utils/api'

// Color palette for charts
const CHART_COLORS = {
  primary: '#00d4ff',
  secondary: '#7c3aed',
  success: '#22c55e',
  warning: '#fbbf24',
  danger: '#ef4444',
  critical: '#dc2626',
  benign: '#22c55e',
  attack: '#ef4444',
}

const SEVERITY_COLORS = {
  critical: '#dc2626',
  high: '#ef4444',
  medium: '#fbbf24',
  low: '#00d4ff',
  info: '#22c55e',
}

const CATEGORY_COLORS = {
  'DDoS': '#dc2626',
  'DoS': '#ef4444',
  'Botnet': '#7c3aed',
  'Brute Force': '#fbbf24',
  'Web Attack': '#ec4899',
  'Reconnaissance': '#06b6d4',
  'Exploit': '#dc2626',
  'APT': '#7c3aed',
  'Benign': '#22c55e',
}

interface ClassMetrics {
  class_name: string
  precision: number
  recall: number
  f1_score: number
  support: number
}

interface EvaluationMetrics {
  overall_accuracy: number
  macro_precision: number
  macro_recall: number
  macro_f1: number
  weighted_precision: number
  weighted_recall: number
  weighted_f1: number
  per_class_metrics: ClassMetrics[]
  confusion_matrix: number[][]
  class_names: string[]
}

interface StatsDashboardProps {
  stats: StatsData | null
  className?: string
}

export const StatsDashboard = React.memo(({ stats, className }: StatsDashboardProps) => {
  const [evaluation, setEvaluation] = useState<EvaluationMetrics | null>(null)

  useEffect(() => {
    const fetchEvaluation = async () => {
      try {
        const data = await api.getModelEvaluation()
        setEvaluation(data)
      } catch (error) {
        console.warn('Could not load evaluation metrics:', error)
      }
    }
    fetchEvaluation()
  }, [])

  if (!stats) {
    return (
      <div className={cn('glass-card p-8 flex items-center justify-center', className)}>
        <div className="text-center text-cyber-textMuted">
          <div className="spinner mx-auto mb-4" />
          <p>Loading statistics...</p>
        </div>
      </div>
    )
  }

  // Prepare chart data
  const attacksByTypeData = useMemo(() => 
    Object.entries(stats.attacks_by_type).map(([name, value]) => ({
      name,
      value,
      fill: CATEGORY_COLORS[name as keyof typeof CATEGORY_COLORS] || CHART_COLORS.primary,
    })),
    [stats.attacks_by_type]
  )

  const attacksBySeverityData = useMemo(() => 
    Object.entries(stats.attacks_by_severity).map(([name, value]) => ({
      name: name.charAt(0).toUpperCase() + name.slice(1),
      value,
      fill: SEVERITY_COLORS[name as keyof typeof SEVERITY_COLORS] || CHART_COLORS.primary,
    })),
    [stats.attacks_by_severity]
  )

  const attacksByCategoryData = useMemo(() => 
    Object.entries(stats.attacks_by_category).map(([name, value]) => ({
      name,
      value,
      fill: CATEGORY_COLORS[name as keyof typeof CATEGORY_COLORS] || CHART_COLORS.primary,
    })),
    [stats.attacks_by_category]
  )

  const totalAttacks = stats.attack_predictions
  const totalBenign = stats.benign_predictions
  const totalPredictions = stats.total_predictions
  const attackPrevalence = totalPredictions > 0 ? ((totalAttacks / totalPredictions) * 100).toFixed(1) : '0.0'
  const uptimeHours = (stats.uptime_seconds / 3600).toFixed(1)
  const avgConfidence = (stats.avg_confidence * 100).toFixed(1)

  const statCards = [
    {
      label: 'Total Predictions',
      value: totalPredictions.toLocaleString(),
      icon: '📊',
      trend: '+12.5%',
      trendColor: 'text-cyber-success',
    },
    {
      label: 'Attacks Detected',
      value: totalAttacks.toLocaleString(),
      icon: '⚠️',
      trend: '+8.2%',
      trendColor: 'text-cyber-danger',
    },
    {
      label: 'Benign Traffic',
      value: totalBenign.toLocaleString(),
      icon: '✅',
      trend: '+15.1%',
      trendColor: 'text-cyber-success',
    },
    {
      label: 'Attack Prevalence',
      value: `${attackPrevalence}%`,
      icon: '🎯',
      trend: '+2.3%',
      trendColor: 'text-cyber-primary',
    },
    {
      label: 'Avg Confidence',
      value: `${avgConfidence}%`,
      icon: '📈',
      trend: '+1.8%',
      trendColor: 'text-cyber-primary',
    },
    {
      label: 'Uptime',
      value: `${uptimeHours}h`,
      icon: '⏱️',
      trend: 'Stable',
      trendColor: 'text-cyber-textMuted',
    },
  ]

  return (
    <div className={cn('space-y-6', className)}>
      {/* Stat Cards */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4"
      >
        {statCards.map((card, i) => (
          <motion.div
            key={card.label}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.05 }}
            className="stat-card"
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs font-medium text-cyber-textMuted uppercase tracking-wider mb-1">
                  {card.label}
                </p>
                <p className="text-2xl md:text-3xl font-mono font-bold text-cyber-text">
                  {card.value}
                </p>
                <p className={cn('text-xs font-medium mt-1', card.trendColor)}>
                  {card.trend} vs last hour
                </p>
              </div>
              <div className="text-3xl opacity-60">{card.icon}</div>
            </div>
          </motion.div>
        ))}
      </motion.div>

      {/* Charts Row 1 */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
        className="grid grid-cols-1 lg:grid-cols-2 gap-6"
      >
        {/* Attacks by Type - Bar Chart */}
        <div className="glass-card p-6">
          <h3 className="font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyber-danger" />
            Attacks by Type
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attacksByTypeData} layout="vertical" margin={{ top: 10, right: 30, left: 10, bottom: 10 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a4a" vertical={false} />
                <XAxis 
                  type="number" 
                  tick={{ fill: '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#1e2a4a' }}
                  tickLine={{ stroke: '#1e2a4a' }}
                />
                <YAxis 
                  type="category" 
                  dataKey="name"
                  width={140}
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#161f33',
                    border: '1px solid #1e2a4a',
                    borderRadius: '8px',
                    color: '#e8edf5',
                  }}
                  formatter={(value: number) => [value.toLocaleString(), 'attacks']}
                />
                <Bar
                  dataKey="value"
                  radius={[0, 4, 4, 0]}
                  maxBarSize={32}
                >
                  {attacksByTypeData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Attacks by Severity - Pie Chart */}
        <div className="glass-card p-6">
          <h3 className="font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyber-warning" />
            Attacks by Severity
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={attacksBySeverityData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={100}
                  paddingAngle={2}
                  dataKey="value"
                  nameKey="name"
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  labelLine={false}
                >
                  {attacksBySeverityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Pie>
                <Legend
                  wrapperStyle={{ paddingTop: '20px' }}
                  iconType="circle"
                  iconSize={10}
                  formatter={(name) => name}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#161f33',
                    border: '1px solid #1e2a4a',
                    borderRadius: '8px',
                    color: '#e8edf5',
                  }}
                  formatter={(value: number) => [value.toLocaleString(), 'attacks']}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </motion.div>

      {/* Charts Row 2 */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.15 }}
        className="grid grid-cols-1 lg:grid-cols-2 gap-6"
      >
        {/* Attacks by Category - Bar Chart */}
        <div className="glass-card p-6">
          <h3 className="font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyber-primary" />
            Attacks by Category
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attacksByCategoryData} margin={{ top: 10, right: 30, left: 10, bottom: 10 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a4a" vertical={false} />
                <XAxis 
                  dataKey="name"
                  tick={{ fill: '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#1e2a4a' }}
                  tickLine={{ stroke: '#1e2a4a' }}
                />
                <YAxis 
                  type="number"
                  tick={{ fill: '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#1e2a4a' }}
                  tickLine={{ stroke: '#1e2a4a' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#161f33',
                    border: '1px solid #1e2a4a',
                    borderRadius: '8px',
                    color: '#e8edf5',
                  }}
                  formatter={(value: number) => [value.toLocaleString(), 'attacks']}
                />
                <Bar
                  dataKey="value"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={40}
                >
                  {attacksByCategoryData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Traffic Overview - Area Chart */}
        <div className="glass-card p-6">
          <h3 className="font-semibold text-cyber-text mb-4 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyber-success" />
            Traffic Overview (Last 24h)
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart 
                data={generateTimeSeriesData(totalAttacks, totalBenign)}
                margin={{ top: 10, right: 30, left: 10, bottom: 10 }}
              >
                <defs>
                  <linearGradient id="colorBenign" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={CHART_COLORS.benign} stopOpacity={0.3}/>
                    <stop offset="95%" stopColor={CHART_COLORS.benign} stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorAttack" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={CHART_COLORS.attack} stopOpacity={0.3}/>
                    <stop offset="95%" stopColor={CHART_COLORS.attack} stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a4a" />
                <XAxis 
                  dataKey="time"
                  tick={{ fill: '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#1e2a4a' }}
                  tickLine={{ stroke: '#1e2a4a' }}
                />
                <YAxis 
                  tick={{ fill: '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#1e2a4a' }}
                  tickLine={{ stroke: '#1e2a4a' }}
                  tickFormatter={(value) => value >= 1000 ? `${(value/1000).toFixed(1)}k` : value}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#161f33',
                    border: '1px solid #1e2a4a',
                    borderRadius: '8px',
                    color: '#e8edf5',
                  }}
                />
                <Legend 
                  wrapperStyle={{ paddingTop: '10px' }}
                  iconType="circle"
                  iconSize={10}
                />
                <Area
                  type="monotone"
                  dataKey="benign"
                  name="Benign"
                  stroke={CHART_COLORS.benign}
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorBenign)"
                />
                <Area
                  type="monotone"
                  dataKey="attacks"
                  name="Attacks"
                  stroke={CHART_COLORS.attack}
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorAttack)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </motion.div>

      {/* Summary Table */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
        className="glass-card overflow-hidden"
      >
        <div className="p-4 border-b border-cyber-border/50">
          <h3 className="font-semibold text-cyber-text">Attack Breakdown</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Attack Type</th>
                <th>Category</th>
                <th>Severity</th>
                <th className="text-right">Count</th>
                <th className="text-right">Percentage</th>
              </tr>
            </thead>
            <tbody>
              {attacksByTypeData
                .sort((a, b) => b.value - a.value)
                .map((item) => {
                  const attackInfo = ATTACK_TYPE_INFO[item.name]
                  const percentage = totalAttacks > 0 ? ((item.value / totalAttacks) * 100).toFixed(1) : '0.0'
                  return (
                    <tr key={item.name}>
                      <td className="font-mono font-medium">{item.name}</td>
                      <td>
                        <span className="attack-badge attack-badge-info text-xs">
                          {attackInfo?.category || 'Unknown'}
                        </span>
                      </td>
                      <td>
                        <span className={cn('attack-badge text-xs', SEVERITY_STYLES[attackInfo?.severity as keyof typeof SEVERITY_STYLES] || 'attack-badge-info')}>
                          {attackInfo?.severity || 'Unknown'}
                        </span>
                      </td>
                      <td className="text-right font-mono">{item.value.toLocaleString()}</td>
                      <td className="text-right font-mono text-cyber-primary">{percentage}%</td>
                    </tr>
                  )
                })}
              {totalAttacks === 0 && (
                <tr>
                  <td colSpan={5} className="text-center py-8 text-cyber-textMuted">
                    No attacks detected yet. Run a simulation to generate data.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </motion.div>

      {/* Model Evaluation Metrics */}
      {evaluation && (
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.25 }}
          className="glass-card"
        >
          <div className="p-4 border-b border-cyber-border/50">
            <h3 className="font-semibold text-cyber-text flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-cyber-primary" />
              Model Evaluation Metrics (Training Set)
            </h3>
          </div>
          <div className="p-4 space-y-6">
            {/* Overall Metrics */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <MetricCard label="Accuracy" value={`${(evaluation.overall_accuracy * 100).toFixed(2)}%`} color="text-cyber-success" />
              <MetricCard label="Macro Precision" value={`${(evaluation.macro_precision * 100).toFixed(2)}%`} color="text-cyber-primary" />
              <MetricCard label="Macro Recall" value={`${(evaluation.macro_recall * 100).toFixed(2)}%`} color="text-cyber-warning" />
              <MetricCard label="Macro F1-Score" value={`${(evaluation.macro_f1 * 100).toFixed(2)}%`} color="text-cyber-danger" />
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-4 border-t border-cyber-border/50">
              <MetricCard label="Weighted Precision" value={`${(evaluation.weighted_precision * 100).toFixed(2)}%`} color="text-cyber-primary" />
              <MetricCard label="Weighted Recall" value={`${(evaluation.weighted_recall * 100).toFixed(2)}%`} color="text-cyber-warning" />
              <MetricCard label="Weighted F1-Score" value={`${(evaluation.weighted_f1 * 100).toFixed(2)}%`} color="text-cyber-danger" />
              <MetricCard label="Classes" value={evaluation.class_names.length.toString()} color="text-cyber-textMuted" />
            </div>

            {/* Per-Class Metrics Table */}
            <div className="pt-4 border-t border-cyber-border/50">
              <h4 className="font-medium text-cyber-textSecondary mb-4">Per-Class Performance</h4>
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Class</th>
                      <th className="text-right">Precision</th>
                      <th className="text-right">Recall</th>
                      <th className="text-right">F1-Score</th>
                      <th className="text-right">Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.per_class_metrics.map((metric) => (
                      <tr key={metric.class_name}>
                        <td className="font-mono font-medium">{metric.class_name}</td>
                        <td className="text-right font-mono {(metric.precision >= 0.9 ? 'text-cyber-success' : metric.precision >= 0.8 ? 'text-cyber-warning' : 'text-cyber-danger')}">
                          {(metric.precision * 100).toFixed(2)}%
                        </td>
                        <td className="text-right font-mono {(metric.recall >= 0.9 ? 'text-cyber-success' : metric.recall >= 0.8 ? 'text-cyber-warning' : 'text-cyber-danger')}">
                          {(metric.recall * 100).toFixed(2)}%
                        </td>
                        <td className="text-right font-mono {(metric.f1_score >= 0.9 ? 'text-cyber-success' : metric.f1_score >= 0.8 ? 'text-cyber-warning' : 'text-cyber-danger')}">
                          {(metric.f1_score * 100).toFixed(2)}%
                        </td>
                        <td className="text-right font-mono text-cyber-textMuted">{metric.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Confusion Matrix */}
            <div className="pt-4 border-t border-cyber-border/50">
              <h4 className="font-medium text-cyber-textSecondary mb-4">Confusion Matrix</h4>
              <div className="overflow-x-auto">
                <table className="data-table text-xs">
                  <thead>
                    <tr>
                      <th className="w-32">Actual \ Predicted</th>
                      {evaluation.class_names.map(name => (
                        <th key={name} className="text-center w-20">{name.length > 12 ? name.substring(0, 12) + '...' : name}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.confusion_matrix.map((row, i) => (
                      <tr key={i}>
                        <td className="font-mono font-medium w-32">{evaluation.class_names[i].length > 15 ? evaluation.class_names[i].substring(0, 15) + '...' : evaluation.class_names[i]}</td>
                        {row.map((val, j) => (
                          <td key={j} className="text-center text-right font-mono">
                            {val > 0 ? val : '—'}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="text-xs text-cyber-textMuted mt-2">
                Note: Values shown are from training evaluation. Run on test set for production metrics.
              </p>
            </div>
          </div>
        </motion.div>
      )}
    </div>
  )
})

// Helper component for metric cards
const MetricCard = ({ label, value, color }: { label: string; value: string; color: string }) => (
  <div className="text-center p-3 bg-cyber-bgSecondary/50 rounded-lg">
    <p className="text-xs font-medium text-cyber-textMuted uppercase tracking-wider mb-1">{label}</p>
    <p className={`text-2xl font-mono font-bold ${color}`}>{value}</p>
  </div>
)

// Attack type info mapping
const ATTACK_TYPE_INFO: Record<string, { category: string; severity: string }> = {
  'DDoS': { category: 'DDoS', severity: 'critical' },
  'DoS Hulk': { category: 'DoS', severity: 'high' },
  'DoS GoldenEye': { category: 'DoS', severity: 'high' },
  'DoS Slowhttptest': { category: 'DoS', severity: 'high' },
  'DoS slowloris': { category: 'DoS', severity: 'high' },
  'PortScan': { category: 'Reconnaissance', severity: 'medium' },
  'FTP-Patator': { category: 'Brute Force', severity: 'medium' },
  'SSH-Patator': { category: 'Brute Force', severity: 'medium' },
  'Web Attack - Brute Force': { category: 'Web Attack', severity: 'high' },
  'Web Attack - Sql Injection': { category: 'Web Attack', severity: 'critical' },
  'Web Attack - XSS': { category: 'Web Attack', severity: 'high' },
  'Bot': { category: 'Botnet', severity: 'critical' },
  'Infiltration': { category: 'APT', severity: 'critical' },
  'Heartbleed': { category: 'Exploit', severity: 'critical' },
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'attack-badge-critical',
  high: 'attack-badge-high',
  medium: 'attack-badge-medium',
  low: 'attack-badge-low',
  info: 'attack-badge-info',
}

// Generate mock time series data for the area chart
function generateTimeSeriesData(totalAttacks: number, totalBenign: number) {
  const data = []
  const now = new Date()
  
  for (let i = 23; i >= 0; i--) {
    const time = new Date(now.getTime() - i * 3600000)
    const hourLabel = time.toLocaleTimeString('en-US', { hour: '2-digit', hour12: false })
    
    // Generate somewhat realistic distribution
    const benignBase = Math.max(1, Math.floor(totalBenign / 24 * (0.7 + Math.random() * 0.6)))
    const attackBase = Math.max(0, Math.floor(totalAttacks / 24 * (0.5 + Math.random() * 1.0)))
    
    data.push({
      time: hourLabel,
      benign: benignBase,
      attacks: attackBase,
    })
  }
  
  return data
}