'use client'

import React, { useMemo } from 'react'
import { motion } from 'framer-motion'
import { Shield, AlertTriangle, Monitor, Skull, Server, Wifi } from 'lucide-react'
import { cn } from '../utils/cn'

export interface NetworkNode {
  id: string
  position: { x: number; y: number; z: number } | any
  type: 'benign' | 'attack' | 'target'
  severity?: 'low' | 'medium' | 'high' | 'critical'
  attackType?: string
  ip: string
  connections: string[]
  pulse?: number
}

export interface NetworkLink {
  source: string
  target: string
  strength: number
  suspicious: boolean
}

interface NetworkVisualizationProps {
  nodes: NetworkNode[]
  links: NetworkLink[]
  onNodeClick?: (node: NetworkNode) => void
  selectedNode?: NetworkNode | null
  selectedNodeId?: string | null
  showAttacks?: boolean
  className?: string
}

export const NetworkVisualization = React.memo(({
  nodes,
  links,
  onNodeClick,
  selectedNode,
  selectedNodeId,
  className,
}: NetworkVisualizationProps) => {
  const attackNodes = useMemo(
    () => nodes.filter((n) => n.type === 'attack').slice(0, 4),
    [nodes]
  )
  const benignNodes = useMemo(
    () => nodes.filter((n) => n.type === 'benign').slice(0, 4),
    [nodes]
  )

  const criticalCount = nodes.filter((n) => n.severity === 'critical' || n.severity === 'high').length
  const suspiciousCount = nodes.filter((n) => n.severity === 'medium' || n.severity === 'low').length
  const benignCount = nodes.filter((n) => n.type === 'benign').length

  const hasActiveAttack = attackNodes.length > 0

  return (
    <div className={cn('relative w-full h-[500px] rounded-2xl overflow-hidden glass-card flex flex-col justify-between p-5', className)}>
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 z-10">
        <div className="flex items-center gap-2">
          <div className={cn('w-2.5 h-2.5 rounded-full', hasActiveAttack ? 'bg-cyber-danger animate-ping' : 'bg-cyber-success animate-pulse')} />
          <span className="text-sm font-semibold text-cyber-text">Live Attack &amp; Traffic Flow</span>
        </div>

        <div className="flex items-center gap-4 px-3 py-1.5 rounded-xl bg-cyber-bgSecondary/80 border border-cyber-border/50 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-cyber-success" />
            <span className="text-cyber-textSecondary">Benign:</span>
            <span className="font-mono font-bold text-cyber-success">{benignCount}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-cyber-warning" />
            <span className="text-cyber-textSecondary">Suspicious:</span>
            <span className="font-mono font-bold text-cyber-warning">{suspiciousCount}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-cyber-danger" />
            <span className="text-cyber-textSecondary">Critical:</span>
            <span className="font-mono font-bold text-cyber-danger">{criticalCount}</span>
          </div>
        </div>
      </div>

      {/* Main Diagram: Attacker (Left) -> IDS Sensor (Center) -> Receiver PCs (Right) */}
      <div className="relative flex-1 grid grid-cols-3 items-center gap-4 my-4">
        {/* Background grid */}
        <div className="absolute inset-0 bg-grid-pattern opacity-30 pointer-events-none rounded-xl" />

        {/* LEFT: Attackers / External Sources */}
        <div className="flex flex-col gap-3 z-10">
          <div className="text-xs font-mono uppercase tracking-wider text-cyber-danger flex items-center gap-1.5 mb-1">
            <Skull className="w-3.5 h-3.5" />
            <span>Attacker / Source</span>
          </div>
          {attackNodes.length === 0 ? (
            <div className="p-3 rounded-xl border border-cyber-border/50 bg-cyber-bgSecondary/60 text-xs text-cyber-textMuted">
              No active attackers detected
            </div>
          ) : (
            attackNodes.map((node) => {
              const isSelected = selectedNode?.id === node.id || selectedNodeId === node.id
              return (
                <motion.button
                  key={node.id}
                  onClick={() => onNodeClick?.(node)}
                  initial={{ opacity: 0, x: -12 }}
                  animate={{ opacity: 1, x: 0 }}
                  whileHover={{ scale: 1.02 }}
                  className={cn(
                    'text-left p-3 rounded-xl border transition-all',
                    isSelected
                      ? 'border-cyber-danger bg-cyber-danger/20 shadow-lg shadow-cyber-danger/20'
                      : 'border-cyber-danger/40 bg-cyber-bgSecondary/80 hover:border-cyber-danger'
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-cyber-danger truncate">
                      {node.attackType || 'Intrusion'}
                    </span>
                    <AlertTriangle className="w-3.5 h-3.5 text-cyber-danger shrink-0 animate-pulse" />
                  </div>
                  <div className="text-[11px] font-mono text-cyber-textMuted mt-1">
                    {node.ip || '10.0.0.x'}
                  </div>
                </motion.button>
              )
            })
          )}
        </div>

        {/* CENTER: Animated Signal Lines & AI IDS Shield */}
        <div className="relative flex flex-col items-center justify-center h-full z-10">
          {/* SVG Signal Lines */}
          <svg className="absolute inset-0 w-full h-full pointer-events-none" viewBox="0 0 200 200" preserveAspectRatio="none">
            {/* Attack Signal Line */}
            <line
              x1="0"
              y1="70"
              x2="200"
              y2="70"
              stroke={hasActiveAttack ? '#ef4444' : '#334155'}
              strokeWidth="2.5"
              strokeDasharray="6 6"
            />
            {hasActiveAttack && (
              <circle r="4" fill="#ef4444">
                <animateMotion dur="1.2s" repeatCount="indefinite" path="M 0 70 L 200 70" />
              </circle>
            )}

            {/* Benign Signal Line */}
            <line
              x1="0"
              y1="130"
              x2="200"
              y2="130"
              stroke="#22c55e"
              strokeWidth="2"
              strokeDasharray="4 6"
              strokeOpacity="0.6"
            />
            <circle r="3.5" fill="#22c55e">
              <animateMotion dur="2s" repeatCount="indefinite" path="M 0 130 L 200 130" />
            </circle>
          </svg>

          {/* AI IDS Firewall / Sensor */}
          <motion.div
            animate={hasActiveAttack ? { scale: [1, 1.06, 1] } : {}}
            transition={{ duration: 1.5, repeat: Infinity }}
            className={cn(
              'relative px-4 py-3 rounded-2xl border-2 backdrop-blur-md flex flex-col items-center gap-1.5 shadow-xl',
              hasActiveAttack
                ? 'bg-cyber-danger/15 border-cyber-danger text-cyber-danger'
                : 'bg-cyber-primary/15 border-cyber-primary text-cyber-primary'
            )}
          >
            <Shield className="w-7 h-7" />
            <span className="text-xs font-bold tracking-wide uppercase">AI IDS Sensor</span>
            <span className="text-[10px] font-mono text-cyber-textSecondary">
              {hasActiveAttack ? 'THREAT DETECTED' : 'MONITORING'}
            </span>
          </motion.div>
        </div>

        {/* RIGHT: Receiver PCs / Target Systems */}
        <div className="flex flex-col gap-3 z-10">
          <div className="text-xs font-mono uppercase tracking-wider text-cyber-primary flex items-center justify-end gap-1.5 mb-1">
            <span>Receiver / Target PCs</span>
            <Server className="w-3.5 h-3.5" />
          </div>
          {benignNodes.map((node, idx) => {
            const isSelected = selectedNode?.id === node.id
            const isTargeted = hasActiveAttack && idx === 0
            return (
              <motion.button
                key={node.id}
                onClick={() => onNodeClick?.(node)}
                whileHover={{ scale: 1.02 }}
                className={cn(
                  'text-left p-3 rounded-xl border transition-all',
                  isTargeted
                    ? 'border-cyber-warning bg-cyber-warning/10'
                    : isSelected
                    ? 'border-cyber-primary bg-cyber-primary/20'
                    : 'border-cyber-success/40 bg-cyber-bgSecondary/80 hover:border-cyber-primary'
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Monitor className={cn('w-4 h-4', isTargeted ? 'text-cyber-warning' : 'text-cyber-success')} />
                    <span className="text-xs font-semibold text-cyber-text">
                      {idx === 0 ? 'Main Server' : `Workstation-${idx}`}
                    </span>
                  </div>
                  <Wifi className={cn('w-3.5 h-3.5', isTargeted ? 'text-cyber-warning animate-pulse' : 'text-cyber-success')} />
                </div>
                <div className="flex items-center justify-between mt-1">
                  <span className="text-[11px] font-mono text-cyber-textMuted">{node.ip || `192.168.1.${10 + idx}`}</span>
                  <span className={cn('text-[10px] font-mono', isTargeted ? 'text-cyber-warning' : 'text-cyber-success')}>
                    {isTargeted ? 'UNDER ATTACK' : 'PROTECTED'}
                  </span>
                </div>
              </motion.button>
            )
          })}
        </div>
      </div>

      {/* Bottom Legend */}
      <div className="flex items-center justify-between text-xs text-cyber-textMuted border-t border-cyber-border/40 pt-3 z-10">
        <span>Click any Attacker or Receiver node to inspect details</span>
        <span className="font-mono text-cyber-primary">
          {links.length} active flows
        </span>
      </div>
    </div>
  )
})

NetworkVisualization.displayName = 'NetworkVisualization'
