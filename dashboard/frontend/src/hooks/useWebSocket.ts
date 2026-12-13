import { useEffect, useRef, useState, useCallback } from 'react'
import { api } from '../utils/api'

export interface WebSocketMessage {
  type: string
  payload: any
}

export interface AlertEvent {
  id: string
  timestamp: string
  source_ip: string
  destination_ip: string
  protocol?: string | null
  attack_type: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  confidence: number
  category: string
  details: {
    top_predictions?: Array<{ class_id: number; class_name: string; probability: number }>
    is_rare?: boolean
    sample_index?: number
    detection_method?: string
    observed_count?: number
    threshold?: number
    window_seconds?: number
    destination_port?: number
    confidence_note?: string
  }
}

export interface StatsData {
  total_predictions: number
  attack_predictions: number
  benign_predictions: number
  attacks_by_type: Record<string, number>
  attacks_by_severity: Record<string, number>
  attacks_by_category: Record<string, number>
  avg_confidence: number
  uptime_seconds: number
}

interface UseWebSocketOptions {
  onAlert?: (alert: AlertEvent) => void
  onStats?: (stats: StatsData) => void
  onConnect?: () => void
  onDisconnect?: () => void
  autoConnect?: boolean
}

export function useWebSocket(options: UseWebSocketOptions = {}) {
  const {
    onAlert,
    onStats,
    onConnect,
    onDisconnect,
    autoConnect = true,
  } = options

  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const [isConnected, setIsConnected] = useState(false)
  const [lastMessage, setLastMessage] = useState<WebSocketMessage | null>(null)
  const [alerts, setAlerts] = useState<AlertEvent[]>([])
  const [stats, setStats] = useState<StatsData | null>(null)
  const reconnectAttempts = useRef(0)
  const maxReconnectAttempts = 10

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return

    try {
      const wsUrl = api.getWebSocketUrl()
      const ws = new WebSocket(wsUrl)
      wsRef.current = ws

      ws.onopen = () => {
        console.log('[WS] Connected')
        setIsConnected(true)
        reconnectAttempts.current = 0
        onConnect?.()
      }

      ws.onmessage = (event) => {
        try {
          const message: WebSocketMessage = JSON.parse(event.data)
          setLastMessage(message)

          switch (message.type) {
            case 'alert':
              const alert = message.payload as AlertEvent
              setAlerts(prev => [alert, ...prev].slice(0, 200))
              onAlert?.(alert)
              break
            case 'stats':
              const statsData = message.payload as StatsData
              setStats(statsData)
              onStats?.(statsData)
              break
            case 'alerts_history':
              if (message.payload.alerts) {
                setAlerts(message.payload.alerts)
              }
              break
            case 'pong':
              // Heartbeat response
              break
            default:
              console.log('[WS] Unknown message type:', message.type)
          }
        } catch (err) {
          console.error('[WS] Failed to parse message:', err)
        }
      }

      ws.onclose = () => {
        console.log('[WS] Disconnected')
        setIsConnected(false)
        onDisconnect?.()

        // Attempt reconnection with exponential backoff
        if (reconnectAttempts.current < maxReconnectAttempts) {
          const delay = Math.min(1000 * 2 ** reconnectAttempts.current, 30000)
          reconnectAttempts.current++
          console.log(`[WS] Reconnecting in ${delay}ms (attempt ${reconnectAttempts.current})`)
          reconnectTimeoutRef.current = setTimeout(connect, delay)
        }
      }

      ws.onerror = (error) => {
        console.error('[WS] Error:', error)
      }
    } catch (err) {
      console.error('[WS] Failed to create connection:', err)
      setIsConnected(false)
    }
  }, [onAlert, onStats, onConnect, onDisconnect])

  const disconnect = useCallback(() => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }
    if (wsRef.current) {
      wsRef.current.close()
      wsRef.current = null
    }
    setIsConnected(false)
  }, [])

  const send = useCallback((message: any) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(message))
    }
  }, [])

  const ping = useCallback(() => {
    send({ type: 'ping' })
  }, [send])

  // Auto-connect on mount
  useEffect(() => {
    if (autoConnect) {
      connect()
    }

    return () => {
      disconnect()
    }
  }, [autoConnect, connect, disconnect])

  // Heartbeat
  useEffect(() => {
    if (!isConnected) return

    const interval = setInterval(() => {
      ping()
    }, 30000)

    return () => clearInterval(interval)
  }, [isConnected, ping])

  return {
    isConnected,
    lastMessage,
    alerts,
    stats,
    connect,
    disconnect,
    send,
    ping,
  }
}
