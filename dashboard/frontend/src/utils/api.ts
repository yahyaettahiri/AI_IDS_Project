import axios, { AxiosInstance, AxiosError } from 'axios'

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api/v1'

class ApiClient {
  private client: AxiosInstance

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE_URL,
      timeout: 30000,
      headers: {
        'Content-Type': 'application/json',
      },
    })

    this.client.interceptors.response.use(
      (response) => response,
      (error: AxiosError) => {
        const message = (error.response?.data as any)?.detail || error.message || 'An error occurred'
        return Promise.reject(new Error(message))
      }
    )
  }

  // Model info
  async getModelInfo() {
    const { data } = await this.client.get('/model/info')
    return data
  }

  async getFeatureColumns() {
    const { data } = await this.client.get('/model/features')
    return data
  }

  async getFeatureImportance(topN = 15) {
    const { data } = await this.client.get('/model/importance', { params: { top_n: topN } })
    return data
  }

  async getModelEvaluation() {
    const { data } = await this.client.get('/model/evaluation')
    return data
  }

  // Predictions
  async predict(
    features: number[][],
    topK = 3,
    alreadyScaled = false,
    flowMetadata?: Array<{ source_ip?: string; destination_ip?: string; protocol?: string }>,
  ) {
    const { data } = await this.client.post('/predict', {
      features,
      top_k: topK,
      already_scaled: alreadyScaled,
      flow_metadata: flowMetadata,
    })
    return data
  }

  async predictSingle(features: number[], topK = 3) {
    const { data } = await this.client.post('/predict/single', features, { params: { top_k: topK } })
    return data
  }

  // Attack Simulator
  async generateAttackSamples(nSamples: number, attackTypes?: string[]) {
    const { data } = await this.client.post('/attack-simulator/generate', {
      n_samples: nSamples,
      attack_types: attackTypes,
    })
    return data
  }

  async getAttackTypes() {
    const { data } = await this.client.get('/simulation/types')
    return data
  }

  async runTestSimulation(nSamples: number, attackTypes?: string[]) {
    const { data } = await this.client.post('/simulation/run', {
      n_samples: nSamples,
      attack_types: attackTypes || [],
    })
    return data
  }

  // Stats & Alerts
  async getStats() {
    const { data } = await this.client.get('/stats')
    return data
  }

  async getAlerts(limit = 100) {
    const { data } = await this.client.get('/alerts', { params: { limit } })
    return data
  }

  // WebSocket URL
  getWebSocketUrl(): string {
    const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsHost = import.meta.env.VITE_WS_HOST || window.location.host
    return `${wsProtocol}//${wsHost}/api/v1/ws`
  }
}

export const api = new ApiClient()
