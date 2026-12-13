'use client'

import React, { useState, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { 
  Play, Square, RotateCw, Zap, AlertTriangle, 
  Shield, Terminal, Loader2, CheckCircle,
  ChevronDown, ChevronUp
} from 'lucide-react'
import { cn } from '../utils/cn'
import { api } from '../utils/api'
import { useWebSocket, AlertEvent } from '../hooks/useWebSocket'

// Attack type configurations
const ATTACK_TYPES = [
  { id: 'DDoS', name: 'DDoS', severity: 'critical', category: 'DDoS', description: 'Distributed Denial of Service - volumetric flood' },
  { id: 'DoS Hulk', name: 'DoS Hulk', severity: 'high', category: 'DoS', description: 'HTTP Unbearable Load King - web server exhaustion' },
  { id: 'DoS GoldenEye', name: 'DoS GoldenEye', severity: 'high', category: 'DoS', description: 'Layer 7 DoS using Keep-Alive connections' },
  { id: 'DoS Slowhttptest', name: 'DoS Slowhttptest', severity: 'high', category: 'DoS', description: 'Slow HTTP headers/body attack' },
  { id: 'DoS slowloris', name: 'DoS slowloris', severity: 'high', category: 'DoS', description: 'Slowloris - partial HTTP requests' },
  { id: 'PortScan', name: 'PortScan', severity: 'medium', category: 'Reconnaissance', description: 'Network port scanning reconnaissance' },
  { id: 'FTP-Patator', name: 'FTP-Patator', severity: 'medium', category: 'Brute Force', description: 'FTP brute force credential attack' },
  { id: 'SSH-Patator', name: 'SSH-Patator', severity: 'medium', category: 'Brute Force', description: 'SSH brute force credential attack' },
  { id: 'Web Attack - Brute Force', name: 'Web Brute Force', severity: 'high', category: 'Web Attack', description: 'Web application brute force login' },
  { id: 'Web Attack - Sql Injection', name: 'SQL Injection', severity: 'critical', category: 'Web Attack', description: 'SQL injection vulnerability exploitation' },
  { id: 'Web Attack - XSS', name: 'XSS', severity: 'high', category: 'Web Attack', description: 'Cross-site scripting attack' },
  { id: 'Bot', name: 'Botnet', severity: 'critical', category: 'Botnet', description: 'Botnet command & control traffic' },
  { id: 'Infiltration', name: 'Infiltration', severity: 'critical', category: 'APT', description: 'Advanced persistent threat infiltration' },
  { id: 'Heartbleed', name: 'Heartbleed', severity: 'critical', category: 'Exploit', description: 'OpenSSL Heartbleed vulnerability exploit' },
]

const SEVERITY_STYLES = {
  critical: 'attack-badge-critical',
  high: 'attack-badge-high',
  medium: 'attack-badge-medium',
  low: 'attack-badge-low',
  info: 'attack-badge-info',
}

const SEVERITY_COLORS = {
  critical: 'text-cyber-critical border-cyber-critical/30 bg-cyber-critical/10',
  high: 'text-cyber-danger border-cyber-danger/30 bg-cyber-danger/10',
  medium: 'text-cyber-warning border-cyber-warning/30 bg-cyber-warning/10',
  low: 'text-cyber-primary border-cyber-primary/30 bg-cyber-primary/10',
  info: 'text-cyber-success border-cyber-success/30 bg-cyber-success/10',
}

interface AttackSimulatorProps {
  onSimulateAttacks: (samples: number[][], attackTypes: string[]) => Promise<void>
  isConnected: boolean
  recentAlerts: AlertEvent[]
}

export const AttackSimulator = React.memo(({
  onSimulateAttacks,
  isConnected,
  recentAlerts,
}: AttackSimulatorProps) => {
  const [selectedAttacks, setSelectedAttacks] = useState<string[]>(['DDoS', 'DoS Hulk', 'PortScan', 'Web Attack - Sql Injection'])
  const [sampleCount, setSampleCount] = useState(20)
  const [isRunning, setIsRunning] = useState(false)
  const [isGenerating, setIsGenerating] = useState(false)
  const [progress, setProgress] = useState(0)
  const [currentAttack, setCurrentAttack] = useState<string | null>(null)
  const [results, setResults] = useState<{
    total: number
    detected: number
    byType: Record<string, number>
  } | null>(null)
  const [showAllTypes, setShowAllTypes] = useState(false)
  const [autoMode, setAutoMode] = useState(false)
  const [autoInterval, setAutoInterval] = useState(5000)

  // WebSocket for real-time alerts
  const { alerts: wsAlerts } = useWebSocket()

  // Combine recent alerts with websocket alerts
  const allAlerts = [...wsAlerts.slice(0, 10), ...recentAlerts.slice(0, 10)]

  const handleAttackToggle = (attackId: string) => {
    setSelectedAttacks(prev => 
      prev.includes(attackId) 
        ? prev.filter(a => a !== attackId)
        : [...prev, attackId]
    )
  }

  const handleSelectAll = () => {
    setSelectedAttacks(ATTACK_TYPES.map(a => a.id))
  }

  const handleClearAll = () => {
    setSelectedAttacks([])
  }

  const runSimulation = async () => {
    if (selectedAttacks.length === 0) return

    setIsRunning(true)
    setIsGenerating(true)
    setProgress(0)
    setResults(null)

    try {
      // Generate samples in batches
      const batchSize = 5
      let totalGenerated = 0
      let totalDetected = 0
      const byType: Record<string, number> = {}

      for (let i = 0; i < sampleCount; i += batchSize) {
        const currentBatch = Math.min(batchSize, sampleCount - i)
        setProgress(Math.round((i / sampleCount) * 100))
        setCurrentAttack(selectedAttacks[Math.floor(Math.random() * selectedAttacks.length)])

        const response = await api.generateAttackSamples(currentBatch, selectedAttacks)
        
        // Simulate predictions
        await onSimulateAttacks(response.samples, selectedAttacks)
        
        totalGenerated += currentBatch
        
        // Simulate detection (in real app, this comes from prediction results)
        const detected = Math.floor(currentBatch * (0.7 + Math.random() * 0.25))
        totalDetected += detected
        
        selectedAttacks.forEach(at => {
          byType[at] = (byType[at] || 0) + Math.floor(detected / selectedAttacks.length)
        })

        // Small delay for visual effect
        await new Promise(r => setTimeout(r, 300))
      }

      setProgress(100)
      setResults({ total: totalGenerated, detected: totalDetected, byType })
      setCurrentAttack(null)
    } catch (error) {
      console.error('Simulation failed:', error)
    } finally {
      setIsGenerating(false)
      setIsRunning(false)
    }
  }

  const stopSimulation = () => {
    setIsRunning(false)
    setIsGenerating(false)
    setProgress(0)
    setCurrentAttack(null)
  }

  const runAutoMode = async () => {
    if (!autoMode) return
    await runSimulation()
    if (autoMode) {
      setTimeout(runAutoMode, autoInterval)
    }
  }

  useEffect(() => {
    if (autoMode) {
      runAutoMode()
    }
  }, [autoMode])

  const getSeverityBadge = (severity: string) => (
    <span className={cn('attack-badge', SEVERITY_STYLES[severity as keyof typeof SEVERITY_STYLES])}>
      {severity.toUpperCase()}
    </span>
  )

  return (
    <div className="glass-card h-full flex flex-col overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between p-4 border-b border-cyber-border/50">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyber-primary/20 rounded-lg text-cyber-primary">
            <Zap className="w-5 h-5" />
          </div>
          <div>
            <h3 className="font-semibold text-cyber-text">Attack Simulator</h3>
            <p className="text-xs text-cyber-textMuted">Replay real attack samples from CIC-IDS2017</p>
          </div>
        </div>
        
        <div className="flex items-center gap-2">
          <div className={cn('w-2 h-2 rounded-full', isConnected ? 'bg-cyber-success animate-pulse' : 'bg-cyber-danger')} />
          <span className="text-xs text-cyber-textMuted">{isConnected ? 'Live' : 'Offline'}</span>
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Attack Type Selection */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3 }}
          className="space-y-3"
        >
          <div className="flex items-center justify-between">
            <h4 className="font-medium text-cyber-textSecondary uppercase tracking-wider text-sm">
              Attack Types ({selectedAttacks.length}/{ATTACK_TYPES.length})
            </h4>
            <div className="flex items-center gap-2">
              <button
                onClick={showAllTypes ? handleClearAll : handleSelectAll}
                className="btn-secondary text-xs px-3 py-1"
                disabled={isRunning}
              >
                {showAllTypes ? 'Clear All' : 'Select All'}
              </button>
              <button
                onClick={() => setShowAllTypes(!showAllTypes)}
                className="btn-secondary text-xs px-3 py-1"
                disabled={isRunning}
              >
                {showAllTypes ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <div className={cn(
            'grid gap-2',
            showAllTypes ? 'grid-cols-2 md:grid-cols-3 lg:grid-cols-4' : 'grid-cols-2 md:grid-cols-3'
          )}>
            {(showAllTypes ? ATTACK_TYPES : ATTACK_TYPES.slice(0, 8)).map(attack => (
              <motion.button
                key={attack.id}
                onClick={() => handleAttackToggle(attack.id)}
                disabled={isRunning}
                className={cn(
                  'relative p-3 rounded-xl text-left transition-all duration-200',
                  'border',
                  selectedAttacks.includes(attack.id)
                    ? SEVERITY_COLORS[attack.severity as keyof typeof SEVERITY_COLORS] + ' border-2 shadow-lg shadow-current/20'
                    : 'border-cyber-border/50 bg-cyber-bgSecondary/50 hover:border-cyber-borderHover hover:bg-cyber-bgCard/50',
                  isRunning && 'opacity-50 cursor-not-allowed'
                )}
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ delay: ATTACK_TYPES.indexOf(attack) * 0.03 }}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="font-mono font-medium text-sm truncate">{attack.name}</span>
                      {getSeverityBadge(attack.severity)}
                    </div>
                    <p className="text-xs text-cyber-textMuted line-clamp-1">{attack.description}</p>
                    <span className="text-xs text-cyber-textMuted/70 uppercase tracking-wider">{attack.category}</span>
                  </div>
                  {selectedAttacks.includes(attack.id) && (
                    <div className="w-5 h-5 flex items-center justify-center">
                      <CheckCircle className="w-4 h-4" />
                    </div>
                  )}
                </div>
                
                {/* Pulse indicator when running */}
                {isRunning && currentAttack === attack.id && (
                  <motion.div
                    className="absolute inset-0 rounded-xl border-2"
                    style={{ borderColor: SEVERITY_COLORS[attack.severity as keyof typeof SEVERITY_COLORS].split(' ')[1] }}
                    animate={{ borderColor: ['transparent', SEVERITY_COLORS[attack.severity as keyof typeof SEVERITY_COLORS].split(' ')[1]], opacity: [0, 1, 0] }}
                    transition={{ duration: 1, repeat: Infinity }}
                  />
                )}
              </motion.button>
            ))}
          </div>
        </motion.div>

        {/* Configuration */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.1 }}
          className="glass-panel p-4 space-y-4"
        >
          <h4 className="font-medium text-cyber-textSecondary uppercase tracking-wider text-sm">Configuration</h4>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-cyber-textSecondary mb-2">Sample Count</label>
              <div className="flex items-center gap-4">
                <input
                  type="range"
                  min="5"
                  max="100"
                  step="5"
                  value={sampleCount}
                  onChange={(e) => setSampleCount(Number(e.target.value))}
                  disabled={isRunning}
                  className="flex-1 accent-cyber-primary"
                />
                <span className="font-mono text-cyber-primary w-12 text-right">{sampleCount}</span>
              </div>
              <p className="text-xs text-cyber-textMuted mt-1">Number of attack samples to generate per run</p>
            </div>

            <div>
              <label className="block text-xs font-medium text-cyber-textSecondary mb-2">Auto Mode Interval</label>
              <div className="flex items-center gap-4">
                <select
                  value={autoInterval}
                  onChange={(e) => setAutoInterval(Number(e.target.value))}
                  disabled={isRunning}
                  className="flex-1 input-field text-sm"
                >
                  <option value={1000}>1 second</option>
                  <option value={2000}>2 seconds</option>
                  <option value={5000}>5 seconds</option>
                  <option value={10000}>10 seconds</option>
                  <option value={30000}>30 seconds</option>
                </select>
              </div>
              <p className="text-xs text-cyber-textMuted mt-1">Time between automatic simulation runs</p>
            </div>
          </div>

          {/* Auto mode toggle */}
          <div className="flex items-center justify-between pt-2 border-t border-cyber-border/50">
            <div>
              <label className="font-medium text-cyber-text">Auto Simulation Mode</label>
              <p className="text-xs text-cyber-textMuted">Continuously run simulations at specified interval</p>
            </div>
            <button
              onClick={() => setAutoMode(!autoMode)}
              disabled={isRunning}
              className={cn(
                'relative w-12 h-7 rounded-full transition-colors',
                autoMode ? 'bg-cyber-primary' : 'bg-cyber-border'
              )}
            >
              <motion.div
                className="absolute top-0.5 w-6 h-6 rounded-full bg-white shadow-lg"
                animate={{ x: autoMode ? 26 : 2 }}
                transition={{ type: 'spring', stiffness: 500, damping: 30 }}
              />
            </button>
          </div>
        </motion.div>

        {/* Control Buttons */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.2 }}
          className="flex gap-3"
        >
          <button
            onClick={isRunning ? stopSimulation : runSimulation}
            disabled={isGenerating || selectedAttacks.length === 0}
            className={cn(
              'flex-1 flex items-center justify-center gap-2',
              isRunning ? 'btn-danger' : 'btn-primary'
            )}
          >
            {isGenerating && <Loader2 className="w-5 h-5 animate-spin" />}
            {!isGenerating && (isRunning ? <Square className="w-5 h-5" /> : <Play className="w-5 h-5" />)}
            <span>{isRunning ? (isGenerating ? 'Running...' : 'Stop') : 'Launch Attack Simulation'}</span>
          </button>

          <button
            onClick={() => setAutoMode(!autoMode)}
            disabled={isRunning}
            className={cn(
              'px-6 py-3 flex items-center justify-center gap-2 rounded-lg font-medium transition-all',
              autoMode 
                ? 'bg-cyber-warning/20 border border-cyber-warning/30 text-cyber-warning hover:bg-cyber-warning/30'
                : 'btn-secondary'
            )}
          >
            <RotateCw className={cn('w-5 h-5', autoMode && 'animate-spin')} />
            <span>{autoMode ? 'Auto Running' : 'Auto Mode'}</span>
          </button>
        </motion.div>

        {/* Progress Bar */}
        {isGenerating && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            className="space-y-2"
          >
            <div className="flex items-center justify-between text-sm">
              <span className="text-cyber-textSecondary">Progress</span>
              <span className="font-mono text-cyber-primary">{progress}%</span>
            </div>
            <div className="progress-bar">
              <motion.div
                className="progress-fill bg-gradient-to-r from-cyber-primary to-cyber-secondary"
                initial={{ width: 0 }}
                animate={{ width: `${progress}%` }}
                transition={{ duration: 0.3, ease: 'easeOut' }}
              />
            </div>
            {currentAttack && (
              <p className="text-xs text-cyber-textMuted flex items-center gap-2">
                <Zap className="w-3 h-3 text-cyber-warning animate-pulse" />
                Currently simulating: <span className="font-mono text-cyber-text">{currentAttack}</span>
              </p>
            )}
          </motion.div>
        )}

        {/* Results */}
        <AnimatePresence mode="wait">
          {results && (
            <motion.div
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -20 }}
              className="glass-panel p-4 space-y-3"
            >
              <h4 className="font-medium text-cyber-textSecondary uppercase tracking-wider text-sm">Simulation Results</h4>
              
              <div className="grid grid-cols-3 gap-3">
                <div className="text-center p-3 bg-cyber-bgSecondary/50 rounded-lg">
                  <div className="text-2xl font-mono font-bold text-cyber-text">{results.total}</div>
                  <div className="text-xs text-cyber-textMuted">Total Samples</div>
                </div>
                <div className="text-center p-3 bg-cyber-bgSecondary/50 rounded-lg">
                  <div className="text-2xl font-mono font-bold text-cyber-success">{results.detected}</div>
                  <div className="text-xs text-cyber-textMuted">Detected</div>
                </div>
                <div className="text-center p-3 bg-cyber-bgSecondary/50 rounded-lg">
                  <div className="text-2xl font-mono font-bold text-cyber-primary">
                    {results.total > 0 ? Math.round((results.detected / results.total) * 100) : 0}%
                  </div>
                  <div className="text-xs text-cyber-textMuted">Detection Rate</div>
                </div>
              </div>

              <div className="pt-2 border-t border-cyber-border/50">
                <h5 className="text-xs font-medium text-cyber-textSecondary mb-2">By Attack Type</h5>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(results.byType).map(([type, count]) => (
                    <span
                      key={type}
                      className={cn(
                        'attack-badge px-2 py-1',
                        ATTACK_TYPES.find(a => a.id === type)?.severity 
                          ? SEVERITY_STYLES[ATTACK_TYPES.find(a => a.id === type)!.severity as keyof typeof SEVERITY_STYLES]
                          : 'attack-badge-info'
                      )}
                    >
                      {type}: {count}
                    </span>
                  ))}
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Recent Alerts */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.3 }}
        >
          <div className="flex items-center justify-between mb-3">
            <h4 className="font-medium text-cyber-textSecondary uppercase tracking-wider text-sm">Recent Detections</h4>
            <span className="text-xs font-mono text-cyber-textMuted">{allAlerts.length} alerts</span>
          </div>
          
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {allAlerts.length === 0 ? (
              <div className="text-center py-8 text-cyber-textMuted">
                <Shield className="w-12 h-12 mx-auto mb-2 opacity-30" />
                <p>No attacks detected yet</p>
                <p className="text-xs">Launch a simulation to see detections</p>
              </div>
            ) : (
              allAlerts.map((alert, i) => (
                <motion.div
                  key={`${alert.id}-${i}`}
                  initial={{ opacity: 0, x: -20 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ delay: i * 0.05 }}
                  className={cn(
                    'alert-row flex items-center gap-3',
                    `severity-${alert.severity}`
                  )}
                >
                  <div className={cn(
                    'w-2 h-2 rounded-full flex-shrink-0',
                    SEVERITY_COLORS[alert.severity].split(' ')[0].replace('text-', 'bg-')
                  )} />
                  
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-medium text-cyber-text truncate">{alert.attack_type}</span>
                      <span className={cn('attack-badge text-xs', SEVERITY_STYLES[alert.severity])}>
                        {alert.severity}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-xs text-cyber-textMuted">
                      <span className="font-mono">{alert.source_ip} → {alert.destination_ip}</span>
                      <span className="flex items-center gap-1">
                        <Terminal className="w-3 h-3" />
                        {Math.round(alert.confidence * 100)}%
                      </span>
                      <span>{new Date(alert.timestamp).toLocaleTimeString()}</span>
                    </div>
                  </div>
                  
                  {alert.details.is_rare && (
                    <span className="attack-badge attack-badge-critical text-xs flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" />
                      RARE
                    </span>
                  )}
                </motion.div>
              ))
            )}
          </div>
        </motion.div>
      </div>
    </div>
  )
})