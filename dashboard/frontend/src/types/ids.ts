export type PageId =
  | 'overview'
  | 'live-detection'
  | 'attack-simulator'
  | 'traffic-analysis'
  | 'attack-analysis'
  | 'history'
  | 'model-insights'
  | 'settings'

export interface TopPrediction {
  class_name: string
  probability: number
}

export interface DetectionRecord {
  id: string
  timestamp: string
  recordIndex: number
  sourceIp?: string
  destinationIp?: string
  protocol?: string
  predictedClass: string
  confidence: number
  isAttack: boolean
  severity: string
  category: string
  processingTimeMs?: number
  topPredictions?: TopPrediction[]
  features?: number[]
}

export interface StatsData {
  total_predictions: number
  attack_predictions: number
  benign_predictions: number
  attacks_by_type: Record<string, number>
  attacks_by_severity: Record<string, number>
  attacks_by_category?: Record<string, number>
  avg_confidence: number
  uptime_seconds: number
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
