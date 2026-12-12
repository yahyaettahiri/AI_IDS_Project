'use client'

import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { 
  Brain, Database, Cpu, Zap, Eye, 
  ChevronDown, ExternalLink, Info
} from 'lucide-react'
import { cn } from '../utils/cn'
import { api } from '../utils/api'

interface ModelInfoPanelProps {
  className?: string
}

export const ModelInfoPanel = React.memo(({ className }: ModelInfoPanelProps) => {
  const [modelInfo, setModelInfo] = useState<any>(null)
  const [featureImportance, setFeatureImportance] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [expandedSections, setExpandedSections] = useState<Record<string, boolean>>({
    overview: true,
    features: false,
    classes: true,
    performance: false,
  })

  useEffect(() => {
    loadModelInfo()
  }, [])

  const loadModelInfo = async () => {
    try {
      const [info, importance] = await Promise.all([
        api.getModelInfo(),
        api.getFeatureImportance(20),
      ])
      setModelInfo(info)
      setFeatureImportance(importance)
    } catch (error) {
      console.error('Failed to load model info:', error)
    } finally {
      setLoading(false)
    }
  }

  const toggleSection = (section: string) => {
    setExpandedSections(prev => ({ ...prev, [section]: !prev[section] }))
  }

  if (loading) {
    return (
      <div className={cn('glass-card p-8', className)}>
        <div className="flex items-center justify-center gap-3">
          <div className="spinner" />
          <span className="text-cyber-textMuted">Loading model information...</span>
        </div>
      </div>
    )
  }

  if (!modelInfo) {
    return (
      <div className={cn('glass-card p-8', className)}>
        <p className="text-cyber-danger text-center">Failed to load model information</p>
      </div>
    )
  }

  const severityCounts = modelInfo.rare_classes?.length || 0

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className={cn('glass-card overflow-hidden', className)}
    >
      {/* Header */}
      <div className="p-4 border-b border-cyber-border/50 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gradient-to-br from-cyber-primary to-cyber-secondary rounded-lg">
            <Brain className="w-5 h-5 text-cyber-bg" />
          </div>
          <div>
            <h3 className="font-semibold text-cyber-text">Model Information</h3>
            <p className="text-xs text-cyber-textMuted">XGBoost Intrusion Detection Classifier</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-mono text-cyber-textMuted px-2 py-1 bg-cyber-bgSecondary rounded">
            v1.0.0
          </span>
        </div>
      </div>

      <div className="p-4 space-y-4">
        {/* Overview Section */}
        <SectionCard
          title="Overview"
          icon={<Database className="w-5 h-5" />}
          expanded={expandedSections.overview}
          onToggle={() => toggleSection('overview')}
        >
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <StatItem label="Model Type" value={modelInfo.model_type} icon={<Cpu className="w-4 h-4" />} />
            <StatItem label="Features" value={modelInfo.n_features} icon={<Zap className="w-4 h-4" />} />
            <StatItem label="Classes" value={modelInfo.n_classes} icon={<Eye className="w-4 h-4" />} />
            <StatItem label="Rare Classes" value={severityCounts} icon={<Info className="w-4 h-4" />} />
          </div>
        </SectionCard>

        {/* Feature Importance Section */}
        <SectionCard
          title="Top Feature Importance"
          icon={<Zap className="w-5 h-5" />}
          expanded={expandedSections.features}
          onToggle={() => toggleSection('features')}
        >
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {featureImportance.slice(0, 15).map((item, i) => (
              <FeatureImportanceBar
                key={item.feature}
                rank={i + 1}
                name={item.feature}
                importance={item.importance}
                maxImportance={featureImportance[0]?.importance || 1}
              />
            ))}
          </div>
          {featureImportance.length > 15 && (
            <p className="text-xs text-cyber-textMuted text-center pt-2">
              Showing top 15 of {featureImportance.length} features
            </p>
          )}
        </SectionCard>

        {/* Classes Section */}
        <SectionCard
          title="Attack Classes"
          icon={<Eye className="w-5 h-5" />}
          expanded={expandedSections.classes}
          onToggle={() => toggleSection('classes')}
        >
          <div className="space-y-2 max-h-80 overflow-y-auto">
            {Object.entries(modelInfo.classes).map(([id, name]) => {
              const isRare = modelInfo.rare_classes?.includes(name)
              const severity = modelInfo.severity?.[name as string] || 'unknown'
              const category = modelInfo.categories?.[name as string] || 'Unknown'
              return (
                <ClassRow
                  key={id}
                  id={Number(id)}
                  name={name as string}
                  isRare={isRare}
                  severity={severity}
                  category={category}
                />
              )
            })}
          </div>
        </SectionCard>

        {/* Performance Section */}
        <SectionCard
          title="Performance Metrics"
          icon={<Cpu className="w-5 h-5" />}
          expanded={expandedSections.performance}
          onToggle={() => toggleSection('performance')}
        >
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {modelInfo.metadata?.models?.XGBoost && (
              <>
                <MetricCard 
                  label="Accuracy" 
                  value={`${((modelInfo.metadata.models.XGBoost.metrics?.accuracy || 0) * 100).toFixed(2)}%`} 
                  icon={<Zap className="w-4 h-4" />} 
                />
                <MetricCard 
                  label="F1-Score (Weighted)" 
                  value={`${((modelInfo.metadata.models.XGBoost.metrics?.f1_weighted || 0) * 100).toFixed(2)}%`} 
                  icon={<Brain className="w-4 h-4" />} 
                />
                <MetricCard 
                  label="Training Time" 
                  value={`${modelInfo.metadata.models.XGBoost.training.training_seconds.toFixed(1)}s`} 
                  icon={<Cpu className="w-4 h-4" />} 
                />
                <MetricCard 
                  label="Training Samples" 
                  value={modelInfo.metadata.models.XGBoost.train_rows.toLocaleString()} 
                  icon={<Database className="w-4 h-4" />} 
                />
              </>
            )}
            <MetricCard 
              label="Test Samples" 
              value={modelInfo.metadata?.test_rows?.toLocaleString() || 'N/A'} 
              icon={<Eye className="w-4 h-4" />} 
            />
            <MetricCard 
              label="Load Time" 
              value={`${modelInfo.metadata?.load_seconds?.toFixed(1) || 'N/A'}s`} 
              icon={<Zap className="w-4 h-4" />} 
            />
          </div>
          
          <div className="pt-4 border-t border-cyber-border/50">
            <h5 className="text-xs font-medium text-cyber-textSecondary mb-3">Model Files</h5>
            <div className="space-y-2 text-sm">
              <FileRow path="models/xgboost.json" size="~45 MB" />
              <FileRow path="data/scaler.pkl" size="~12 KB" />
              <FileRow path="data/label_encoder.pkl" size="~8 KB" />
              <FileRow path="data/feature_columns.pkl" size="~4 KB" />
              <FileRow path="models/metadata.json" size="~3 KB" />
            </div>
          </div>
        </SectionCard>
      </div>
    </motion.div>
  )
})

// Sub-components
const SectionCard = ({ title, icon, expanded, onToggle, children }: {
  title: string
  icon: React.ReactNode
  expanded: boolean
  onToggle: () => void
  children: React.ReactNode
}) => (
  <motion.div className="glass-panel rounded-xl overflow-hidden">
    <button onClick={onToggle} className="w-full p-3 flex items-center justify-between hover:bg-cyber-bgCard/50 transition-colors">
      <div className="flex items-center gap-2">
        <div className="p-1.5 bg-cyber-bgSecondary rounded-lg">{icon}</div>
        <span className="font-medium text-cyber-text">{title}</span>
      </div>
      <motion.div
        animate={{ rotate: expanded ? 180 : 0 }}
        className="text-cyber-textMuted"
      >
        <ChevronDown className="w-5 h-5" />
      </motion.div>
    </button>
    <motion.div
      initial={{ height: 0, opacity: 0 }}
      animate={{ height: expanded ? 'auto' : 0, opacity: expanded ? 1 : 0 }}
      transition={{ duration: 0.2 }}
      className="overflow-hidden"
    >
      <div className="px-3 pb-3 border-t border-cyber-border/50">{children}</div>
    </motion.div>
  </motion.div>
)

const StatItem = ({ label, value, icon }: { label: string; value: string | number; icon: React.ReactNode }) => (
  <div className="text-center p-3 bg-cyber-bgSecondary/50 rounded-lg">
    <div className="text-cyber-textMuted mb-1">{icon}</div>
    <p className="text-xl font-mono font-bold text-cyber-text">{value}</p>
    <p className="text-xs text-cyber-textMuted">{label}</p>
  </div>
)

const MetricCard = ({ label, value, icon }: { label: string; value: string; icon: React.ReactNode }) => (
  <div className="p-3 bg-cyber-bgSecondary/50 rounded-lg">
    <div className="flex items-center gap-2 mb-1">
      <div className="text-cyber-primary">{icon}</div>
      <span className="text-xs text-cyber-textMuted uppercase tracking-wider">{label}</span>
    </div>
    <p className="font-mono font-medium text-cyber-text">{value}</p>
  </div>
)

const FileRow = ({ path, size }: { path: string; size: string }) => (
  <div className="flex items-center justify-between p-2 bg-cyber-bgSecondary/50 rounded-lg">
    <div className="flex items-center gap-2">
      <ExternalLink className="w-4 h-4 text-cyber-textMuted" />
      <span className="font-mono text-cyber-textSecondary">{path}</span>
    </div>
    <span className="text-xs text-cyber-textMuted">{size}</span>
  </div>
)

const FeatureImportanceBar = ({ rank, name, importance, maxImportance }: {
  rank: number
  name: string
  importance: number
  maxImportance: number
}) => {
  const width = (importance / maxImportance) * 100
  
  return (
    <div className="group">
      <div className="flex items-center justify-between gap-2 mb-1">
        <span className="font-mono text-cyber-textMuted w-6 text-right">{rank}.</span>
        <span className="text-sm text-cyber-text truncate flex-1">{name}</span>
        <span className="font-mono text-cyber-primary text-sm">{importance.toFixed(4)}</span>
      </div>
      <div className="h-2 bg-cyber-bgSecondary rounded-full overflow-hidden">
        <motion.div
          initial={{ width: 0 }}
          animate={{ width: `${width}%` }}
          transition={{ duration: 0.5, delay: rank * 0.03, ease: 'easeOut' }}
          className="h-full bg-gradient-to-r from-cyber-primary to-cyber-secondary rounded-full"
        />
      </div>
    </div>
  )
}

const ClassRow = ({ id, name, isRare, severity, category }: {
  id: number
  name: string
  isRare: boolean
  severity: string
  category: string
}) => {
  const severityStyles: Record<string, string> = {
    critical: 'attack-badge-critical',
    high: 'attack-badge-high',
    medium: 'attack-badge-medium',
    low: 'attack-badge-low',
    info: 'attack-badge-info',
    unknown: 'attack-badge-info',
  }

  return (
    <div className="flex items-center gap-3 p-2 hover:bg-cyber-bgSecondary/50 rounded-lg transition-colors">
      <span className="font-mono text-cyber-textMuted w-6 text-right">{id}</span>
      <span className="font-medium text-cyber-text flex-1 truncate">{name}</span>
      <span className={cn('attack-badge text-xs', severityStyles[severity] || 'attack-badge-info')}>
        {severity.toUpperCase()}
      </span>
      <span className="attack-badge attack-badge-info text-xs">{category}</span>
      {isRare && (
        <span className="attack-badge attack-badge-critical text-xs flex items-center gap-1">
          <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
          RARE
        </span>
      )}
    </div>
  )
}