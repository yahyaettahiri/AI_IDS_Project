import { useEffect, useState, useCallback } from 'react'
import {
  Shield,
  LayoutDashboard,
  Radio,
  BarChart3,
  ShieldAlert,
  History,
  Cpu,
  Settings,
  Bell,
  User,
  Sun,
  Moon,
  RefreshCw,
  Zap,
} from 'lucide-react'
import { api } from './utils/api'
import { DetectionRecord, PageId, StatsData } from './types/ids'
import { OverviewPage } from './components/OverviewPage'
import { LiveDetectionPage } from './components/LiveDetectionPage'
import { TrafficAnalysisPage } from './components/TrafficAnalysisPage'
import { AttackAnalysisPage } from './components/AttackAnalysisPage'
import { HistoryPage } from './components/HistoryPage'
import { ModelTab } from './components/ModelTab'
import { SettingsPage } from './components/SettingsPage'
import { SimulatorTab } from './components/SimulatorTab'
import { useWebSocket } from './hooks/useWebSocket'
import type { AlertEvent as WebSocketAlert, StatsData as WebSocketStats } from './hooks/useWebSocket'

const HISTORY_STORAGE_KEY = 'cybershield_ids_detection_history'
const LEGACY_HISTORY_STORAGE_KEY = 'aegis_ids_detection_history'

export function App() {
  const [activePage, setActivePage] = useState<PageId>('overview')
  const [stats, setStats] = useState<StatsData | null>(null)
  const [modelInfo, setModelInfo] = useState<any>(null)
  const [evalAccuracy, setEvalAccuracy] = useState<number | undefined>(undefined)
  const [selectedRecord, setSelectedRecord] = useState<DetectionRecord | null>(null)
  const [confidenceThreshold, setConfidenceThreshold] = useState<number>(0.5)
  const [compactTheme, setCompactTheme] = useState<boolean>(true)
  const [refreshing, setRefreshing] = useState(false)
  const [activeModel] = useState<string>('XGBoost')
  const [modelError, setModelError] = useState<string | null>(null)

  const [history, setHistory] = useState<DetectionRecord[]>(() => {
    try {
      const saved =
        localStorage.getItem(HISTORY_STORAGE_KEY) ||
        localStorage.getItem(LEGACY_HISTORY_STORAGE_KEY)
      return saved ? JSON.parse(saved) : []
    } catch {
      return []
    }
  })

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history.slice(0, 500)))
    } catch {
      // ignore storage quota errors
    }
  }, [history])

  const fetchBackendState = useCallback(async () => {
    setRefreshing(true)
    try {
      const [statsRes, infoRes, evalRes] = await Promise.allSettled([
        api.getStats(),
        api.getModelInfo(),
        api.getModelEvaluation(),
      ])
      if (statsRes.status === 'fulfilled') setStats(statsRes.value)
      if (infoRes.status === 'fulfilled') setModelInfo(infoRes.value)
      if (evalRes.status === 'fulfilled' && evalRes.value?.overall_accuracy) {
        setEvalAccuracy(evalRes.value.overall_accuracy)
      }
    } finally {
      setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    fetchBackendState()
  }, [fetchBackendState])

  const handleWebSocketAlert = useCallback((alert: WebSocketAlert) => {
    const record: DetectionRecord = {
      id: alert.id,
      timestamp: alert.timestamp,
      recordIndex: (alert.details?.sample_index ?? 0) + 1,
      sourceIp: alert.source_ip || 'Not provided',
      destinationIp: alert.destination_ip || 'Not provided',
      protocol: alert.protocol || 'Unknown',
      predictedClass: alert.attack_type,
      confidence: alert.confidence,
      isAttack: true,
      severity: alert.severity,
      category: alert.category,
      topPredictions: alert.details?.top_predictions || [],
    }

    setHistory((prev) => {
      if (prev.some((item) => item.id === record.id)) return prev
      return [record, ...prev].slice(0, 500)
    })
  }, [])

  const handleWebSocketStats = useCallback((nextStats: WebSocketStats) => {
    setStats(nextStats)
  }, [])

  const { isConnected } = useWebSocket({
    onAlert: handleWebSocketAlert,
    onStats: handleWebSocketStats,
  })

  const handleNewDetections = (records: DetectionRecord[]) => {
    setHistory((prev) => {
      const knownIds = new Set(prev.map((item) => item.id))
      const freshRecords = records.filter((record) => !knownIds.has(record.id))
      return [...freshRecords, ...prev].slice(0, 500)
    })
    fetchBackendState()
  }

  const handleInspectRecord = (record: DetectionRecord) => {
    setSelectedRecord(record)
    setActivePage('attack-analysis')
  }

  const navItems: Array<{ id: PageId; label: string; icon: any }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'live-detection', label: 'Live Detection', icon: Radio },
    { id: 'attack-simulator', label: 'Attack Simulator', icon: Zap },
    { id: 'traffic-analysis', label: 'Traffic Analysis', icon: BarChart3 },
    { id: 'attack-analysis', label: 'Attack Analysis', icon: ShieldAlert },
    { id: 'history', label: 'Detection History', icon: History },
    { id: 'model-insights', label: 'Model Insights', icon: Cpu },
    { id: 'settings', label: 'Settings', icon: Settings },
  ]

  const unreadAlerts = history.filter((h) => h.isAttack).length

  return (
    <div
      className={`min-h-screen flex ${
        compactTheme ? 'dark-theme bg-[#0B1120] text-slate-100' : 'bg-[#F7F7FC]'
      } text-[#25243A]`}
    >
      {/* Persistent Sidebar */}
      <aside className="w-64 bg-white border-r border-[#E8E7F2] hidden md:flex flex-col justify-between shrink-0">
        <div>
          <div className="h-16 px-6 flex items-center gap-3 border-b border-[#E8E7F2]">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-[#7357E8] to-[#9867F5] text-white flex items-center justify-center shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-sm font-bold text-[#25243A] leading-tight">
                Cybershield IDS
              </h1>
              <p className="text-[11px] text-[#85849A]">Neural Threat Defense</p>
            </div>
          </div>

          <nav className="p-4 space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon
              const active = activePage === item.id
              return (
                <button
                  key={item.id}
                  onClick={() => setActivePage(item.id)}
                  className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                    active
                      ? 'bg-[#EDE8FF] text-[#7357E8] font-semibold'
                      : 'text-[#85849A] hover:bg-[#F7F7FC] hover:text-[#25243A]'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </nav>
        </div>

        <div className="p-4 m-4 rounded-2xl bg-gradient-to-br from-[#EDE8FF] to-[#F7F7FC] border border-[#E5E3F3]">
          <p className="text-xs font-semibold text-[#25243A]">
            XGBoost Engine Active
          </p>
          <p className="text-[11px] text-[#85849A] mt-0.5">
            63 features • 15 classes
          </p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Navigation */}
        <header className="h-16 bg-white border-b border-[#E8E7F2] px-6 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold ${
              isConnected ? 'bg-[#20BFA9]/15 text-[#138A7A]' : 'bg-amber-100 text-amber-800'
            }`}>
              <span className={`w-2 h-2 rounded-full ${isConnected ? 'bg-[#20BFA9]' : 'bg-amber-500'}`} />
              {isConnected ? 'IDS Backend Connected' : 'IDS Backend Offline'}
            </span>
            <span className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[#EDE8FF] text-[#7357E8]">
              AI Model: XGBoost
            </span>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={fetchBackendState}
              disabled={refreshing}
              className="p-2 rounded-xl border border-[#E8E7F2] text-[#85849A] hover:text-[#7357E8] hover:bg-[#F7F7FC] transition-colors"
              title="Refresh Data"
            >
              <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin' : ''}`} />
            </button>

            <button
              onClick={() => setActivePage('history')}
              className="relative p-2 rounded-xl border border-[#E8E7F2] text-[#85849A] hover:text-[#7357E8] hover:bg-[#F7F7FC] transition-colors"
              title="Notifications"
            >
              <Bell className="w-4 h-4" />
              {unreadAlerts > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-[#FF7777] text-white text-[10px] font-bold flex items-center justify-center">
                  {unreadAlerts > 9 ? '9+' : unreadAlerts}
                </span>
              )}
            </button>

            <button
              onClick={() => setCompactTheme((v) => !v)}
              className="p-2 rounded-xl border border-[#E8E7F2] text-[#85849A] hover:text-[#7357E8] hover:bg-[#F7F7FC] transition-colors"
              title="Toggle Soft Contrast"
            >
              {compactTheme ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <div className="flex items-center gap-2 pl-2 border-l border-[#E8E7F2]">
              <div className="w-8 h-8 rounded-xl bg-[#EDE8FF] text-[#7357E8] flex items-center justify-center">
                <User className="w-4 h-4" />
              </div>
              <span className="hidden sm:inline text-xs font-semibold text-[#25243A]">
                SOC Analyst
              </span>
            </div>
          </div>
        </header>

        {/* Mobile Nav */}
        <div className="md:hidden bg-white border-b border-[#E8E7F2] px-4 py-2 flex gap-2 overflow-x-auto">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => setActivePage(item.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap ${
                activePage === item.id
                  ? 'bg-[#EDE8FF] text-[#7357E8]'
                  : 'text-[#85849A]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Page Content */}
        <main className="flex-1 p-6 max-w-7xl w-full mx-auto">
          {modelError && (
            <div className="mb-4 p-3 rounded-xl bg-[#FF7777]/15 border border-[#FF7777]/30 text-[#D94848] text-xs font-medium flex items-center justify-between">
              <span>{modelError}</span>
              <button onClick={() => setModelError(null)} className="underline ml-4">
                Dismiss
              </button>
            </div>
          )}
          {activePage === 'overview' && (
            <OverviewPage
              stats={stats}
              history={history}
              evaluationAccuracy={evalAccuracy}
              onInspectRecord={handleInspectRecord}
              onNavigateLive={() => setActivePage('live-detection')}
            />
          )}
          {activePage === 'live-detection' && (
            <LiveDetectionPage
              onNewDetections={handleNewDetections}
              onInspectRecord={handleInspectRecord}
              confidenceThreshold={confidenceThreshold}
            />
          )}
          {activePage === 'attack-simulator' && (
            <SimulatorTab onSimulationComplete={handleNewDetections} />
          )}
          {activePage === 'traffic-analysis' && (
            <TrafficAnalysisPage stats={stats} history={history} />
          )}
          {activePage === 'attack-analysis' && (
            <AttackAnalysisPage
              record={selectedRecord || history[0] || null}
              onGoToLive={() => setActivePage('live-detection')}
            />
          )}
          {activePage === 'history' && (
            <HistoryPage
              history={history}
              onInspectRecord={handleInspectRecord}
              onClearHistory={() => setHistory([])}
            />
          )}
          {activePage === 'model-insights' && (
            <ModelTab modelInfo={modelInfo} activeModel={activeModel} />
          )}
          {activePage === 'settings' && (
            <SettingsPage
              confidenceThreshold={confidenceThreshold}
              onChangeThreshold={setConfidenceThreshold}
            />
          )}
        </main>
      </div>
    </div>
  )
}

export default App
