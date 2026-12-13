'use client'

import { useState, useEffect, useCallback, useRef } from 'react'
import { motion } from 'framer-motion'
import { 
  NetworkVisualization, NetworkNode, NetworkLink 
} from '../components/NetworkVisualization'
import { AttackSimulator } from '../components/AttackSimulator'
import { StatsDashboard } from '../components/StatsDashboard'
import { ModelInfoPanel } from '../components/ModelInfoPanel'
import { api } from '../utils/api'
import { useWebSocket, AlertEvent, StatsData } from '../hooks/useWebSocket'
import { cn } from '../utils/cn'
import * as THREE from 'three'

// Generate initial network nodes
function generateInitialNodes(): NetworkNode[] {
  const nodes: NetworkNode[] = []
  const nodeCount = 15
  
  // Create benign nodes in a circle
  for (let i = 0; i < nodeCount; i++) {
    const angle = (i / nodeCount) * Math.PI * 2
    const radius = 8 + Math.random() * 4
    nodes.push({
      id: `benign-${i}`,
      position: new THREE.Vector3(
        Math.cos(angle) * radius,
        (Math.random() - 0.5) * 3,
        Math.sin(angle) * radius
      ),
      type: 'benign',
      ip: `192.168.1.${10 + i}`,
      connections: [],
      pulse: Math.random() * Math.PI * 2,
    })
  }
  
  // Add some attack nodes
  const attackTypes = ['DDoS', 'PortScan', 'DoS Hulk', 'Bot', 'Web Attack - Sql Injection']
  for (let i = 0; i < 3; i++) {
    const angle = (i / 3) * Math.PI * 2 + Math.PI / 6
    const radius = 12 + Math.random() * 3
    const severity = ['low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 4)] as any
    nodes.push({
      id: `attack-${i}`,
      position: new THREE.Vector3(
        Math.cos(angle) * radius,
        (Math.random() - 0.5) * 4,
        Math.sin(angle) * radius
      ),
      type: 'attack',
      severity,
      attackType: attackTypes[i % attackTypes.length],
      ip: `10.0.0.${100 + i}`,
      connections: [],
      pulse: Math.random() * Math.PI * 2,
    })
  }
  
  return nodes
}

// Generate links between nodes
function generateLinks(nodes: NetworkNode[]): NetworkLink[] {
  const links: NetworkLink[] = []
  const benignNodes = nodes.filter(n => n.type === 'benign')
  const attackNodes = nodes.filter(n => n.type === 'attack')
  
  // Connect benign nodes in a ring
  for (let i = 0; i < benignNodes.length; i++) {
    const next = (i + 1) % benignNodes.length
    links.push({
      source: benignNodes[i].id,
      target: benignNodes[next].id,
      strength: 0.3 + Math.random() * 0.4,
      suspicious: false,
    })
  }
  
  // Connect some benign nodes to attack nodes
  attackNodes.forEach(attackNode => {
    const numConnections = 2 + Math.floor(Math.random() * 3)
    const shuffled = [...benignNodes].sort(() => Math.random() - 0.5)
    for (let i = 0; i < Math.min(numConnections, shuffled.length); i++) {
      links.push({
        source: shuffled[i].id,
        target: attackNode.id,
        strength: 0.6 + Math.random() * 0.4,
        suspicious: true,
      })
    }
  })
  
  return links
}

export const Dashboard = () => {
  const [nodes, setNodes] = useState<NetworkNode[]>(generateInitialNodes())
  const [links, setLinks] = useState<NetworkLink[]>([])
  const [selectedNode, setSelectedNode] = useState<NetworkNode | null>(null)
  const [stats, setStats] = useState<StatsData | null>({
    total_predictions: 0,
    attack_predictions: 0,
    benign_predictions: 0,
    attacks_by_type: {},
    attacks_by_severity: {},
    attacks_by_category: {},
    avg_confidence: 0,
    uptime_seconds: 0,
  })
  const [alerts, setAlerts] = useState<AlertEvent[]>([])
  
  const nodesRef = useRef(nodes)
  const linksRef = useRef(links)
  
  // Keep refs in sync
  nodesRef.current = nodes
  linksRef.current = links

  const { isConnected, alerts: wsAlerts, stats: wsStats } = useWebSocket({
    onAlert: (alert) => {
      setAlerts(prev => [alert, ...prev].slice(0, 100))
      // Add attack node to visualization
      addAttackNode(alert)
    },
    onStats: (newStats) => {
      setStats(newStats)
    },
  })

  // Initialize links
  useEffect(() => {
    setLinks(generateLinks(nodes))
  }, [nodes])

  // Merge websocket alerts
  useEffect(() => {
    setAlerts(prev => {
      const combined = [...wsAlerts, ...prev]
      const unique = new Map(combined.map(a => [a.id, a]))
      return Array.from(unique.values()).slice(0, 100)
    })
  }, [wsAlerts])

  // Merge websocket stats
  useEffect(() => {
    if (wsStats) setStats(wsStats)
  }, [wsStats])

  const addAttackNode = (alert: AlertEvent) => {
    const severityMap: Record<string, 'low' | 'medium' | 'high' | 'critical'> = {
      'critical': 'critical',
      'high': 'high',
      'medium': 'medium',
      'low': 'low',
      'info': 'low',
    }
    
    const angle = Math.random() * Math.PI * 2
    const radius = 14 + Math.random() * 4
    
    const newNode: NetworkNode = {
      id: `attack-${Date.now()}`,
      position: new THREE.Vector3(
        Math.cos(angle) * radius,
        (Math.random() - 0.5) * 5,
        Math.sin(angle) * radius
      ),
      type: 'attack',
      severity: severityMap[alert.severity] || 'medium',
      attackType: alert.attack_type,
      ip: alert.source_ip,
      connections: [],
      pulse: Math.random() * Math.PI * 2,
    }
    
    setNodes(prev => [...prev, newNode])
    
    // Add suspicious connections to random benign nodes
    setTimeout(() => {
      const benignNodes = nodesRef.current.filter(n => n.type === 'benign')
      const numConnections = 2 + Math.floor(Math.random() * 3)
      const shuffled = [...benignNodes].sort(() => Math.random() - 0.5)
      
      const newLinks: NetworkLink[] = []
      for (let i = 0; i < Math.min(numConnections, shuffled.length); i++) {
        newLinks.push({
          source: shuffled[i].id,
          target: newNode.id,
          strength: 0.7 + Math.random() * 0.3,
          suspicious: true,
        })
      }
      
      setLinks(prev => [...prev, ...newLinks])
    }, 500)
  }

  const handleNodeClick = useCallback((node: NetworkNode) => {
    setSelectedNode(node)
  }, [])

  const handleSimulateAttacks = useCallback(async (samples: number[][], _attackTypes: string[]) => {
    try {
      // Call prediction API
      const response = await api.predict(samples)
      
      // Process results - in real app, this would come from the API response
      console.log('Prediction results:', response)
    } catch (error) {
      console.error('Simulation prediction failed:', error)
    }
  }, [])

  return (
    <div className="h-full flex flex-col overflow-hidden">
      {/* Page Header */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="mb-6"
      >
        <h1 className="text-3xl md:text-4xl font-bold bg-gradient-to-r from-cyber-primary to-cyber-secondary bg-clip-text text-transparent mb-2">
          AI Intrusion Detection Dashboard
        </h1>
        <p className="text-cyber-textMuted max-w-2xl">
          Real-time network threat detection powered by XGBoost on CIC-IDS2017 dataset.
          Monitor 15 attack classes across 63 network flow features.
        </p>
      </motion.div>

      {/* Main Grid */}
      <div className="flex-1 overflow-y-auto space-y-6">
        {/* Top Row: Stats + Network Visualization */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Stats Dashboard - 2/3 width */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
            className="lg:col-span-2 min-w-0"
          >
            <StatsDashboard stats={stats} />
          </motion.div>

          {/* Network Visualization - 1/3 width */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.15 }}
            className="min-w-0"
          >
            <div className="glass-card h-[500px] overflow-hidden">
              <div className="p-4 border-b border-cyber-border/50 flex items-center justify-between">
                <h3 className="font-semibold text-cyber-text flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-cyber-primary" />
                  Network Topology
                </h3>
                <div className="flex items-center gap-2 text-xs text-cyber-textMuted">
                  <span className="font-mono">{nodes.filter(n => n.type === 'benign').length}</span>
                  <span className="text-cyber-success">●</span>
                  <span className="font-mono">{nodes.filter(n => n.type === 'attack').length}</span>
                  <span className="text-cyber-danger">●</span>
                </div>
              </div>
              <div className="h-[calc(100%-56px)]">
                <NetworkVisualization
                  nodes={nodes}
                  links={links}
                  selectedNodeId={selectedNode?.id || null}
                  onNodeClick={handleNodeClick}
                  showAttacks={true}
                />
              </div>
            </div>
          </motion.div>
        </div>

        {/* Bottom Row: Attack Simulator + Model Info */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Attack Simulator */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
            className="min-w-0"
          >
            <AttackSimulator
              onSimulateAttacks={handleSimulateAttacks}
              isConnected={isConnected}
              recentAlerts={alerts}
            />
          </motion.div>

          {/* Model Info Panel */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.25 }}
            className="min-w-0"
          >
            <ModelInfoPanel />
          </motion.div>
        </div>
      </div>

      {/* Selected Node Detail Modal */}
      {selectedNode && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm"
          onClick={() => setSelectedNode(null)}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 20 }}
            className="glass-card w-full max-w-md max-h-[80vh] overflow-y-auto"
            onClick={e => e.stopPropagation()}
          >
            <div className="p-4 border-b border-cyber-border/50 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className={cn(
                  'p-2 rounded-lg',
                  selectedNode.type === 'benign' 
                    ? 'bg-cyber-success/20 text-cyber-success' 
                    : 'bg-cyber-danger/20 text-cyber-danger'
                )}>
                  {selectedNode.type === 'benign' ? (
                    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                    </svg>
                  ) : (
                    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                    </svg>
                  )}
                </div>
                <div>
                  <h3 className="font-semibold text-cyber-text">{selectedNode.type === 'benign' ? 'Benign Node' : 'Attack Node'}</h3>
                  <p className="text-xs font-mono text-cyber-textMuted">{selectedNode.ip}</p>
                </div>
              </div>
              <button onClick={() => setSelectedNode(null)} className="p-1 rounded-lg hover:bg-cyber-bgSecondary transition-colors text-cyber-textMuted">
                <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            
            <div className="p-4 space-y-4">
              {selectedNode.type === 'attack' && (
                <>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="attack-badge attack-badge-critical text-xs">
                      {selectedNode.attackType || 'Unknown Attack'}
                    </span>
                    {selectedNode.severity && (
                      <span className={cn('attack-badge text-xs', 
                        selectedNode.severity === 'critical' && 'attack-badge-critical',
                        selectedNode.severity === 'high' && 'attack-badge-high',
                        selectedNode.severity === 'medium' && 'attack-badge-medium',
                        selectedNode.severity === 'low' && 'attack-badge-low'
                      )}>
                        {selectedNode.severity.toUpperCase()}
                      </span>
                    )}
                  </div>
                </>
              )}
              
              <div className="space-y-3 pt-2 border-t border-cyber-border/50">
                <DetailRow label="Node ID" value={selectedNode.id} />
                <DetailRow label="IP Address" value={selectedNode.ip} />
                <DetailRow label="Type" value={selectedNode.type} />
                <DetailRow label="Connections" value={linksRef.current.filter(l => l.source === selectedNode.id || l.target === selectedNode.id).length} />
                {selectedNode.attackType && <DetailRow label="Attack Type" value={selectedNode.attackType} />}
                {selectedNode.severity && <DetailRow label="Severity" value={selectedNode.severity.toUpperCase()} />}
              </div>
              
              <div className="pt-2 border-t border-cyber-border/50 flex gap-3">
                <button className="btn-secondary flex-1 text-sm" onClick={() => setSelectedNode(null)}>
                  Close
                </button>
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </div>
  )
}

const DetailRow = ({ label, value }: { label: string; value: string | number }) => (
  <div className="flex items-center justify-between text-sm">
    <span className="text-cyber-textMuted">{label}</span>
    <span className="font-mono text-cyber-text">{value}</span>
  </div>
)