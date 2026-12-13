import { useEffect, useState } from 'react'
import { Play, Square, Zap, AlertCircle, Loader2 } from 'lucide-react'
import { api } from '../utils/api'
import { DetectionRecord } from '../types/ids'

interface SimulatorTabProps {
  onSimulationComplete: (records: DetectionRecord[]) => void
}

interface SimResultItem {
  prediction_id: string
  expected_class_name: string
  predicted_class_name?: string
  predicted_class?: string
  confidence: number
  is_attack: boolean
  type_correct: boolean
  category: string
  severity: string
  top_predictions?: Array<{ class_name: string; probability: number }>
}

export function SimulatorTab({ onSimulationComplete }: SimulatorTabProps) {
  const [attackTypes, setAttackTypes] = useState<string[]>([])
  const [sampleCounts, setSampleCounts] = useState<Record<string, number>>({})
  const [selectedTypes, setSelectedTypes] = useState<string[]>([])
  const [sampleCount, setSampleCount] = useState<number>(15)
  const [isRunning, setIsRunning] = useState(false)
  const [autoMode, setAutoMode] = useState(false)
  const [isLoadingTypes, setIsLoadingTypes] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [results, setResults] = useState<SimResultItem[]>([])
  const [summary, setSummary] = useState<{
    total: number
    attacks: number
    correctType: number
    detectionRate: number
    avgConfidence: number
  } | null>(null)

  useEffect(() => {
    api
      .getAttackTypes()
      .then((data) => {
        const types = data?.attack_types || []
        setAttackTypes(types)
        setSampleCounts(data?.sample_counts || {})
      })
      .catch((err) => setError(err.message))
      .finally(() => setIsLoadingTypes(false))
  }, [])

  const toggleType = (type: string) => {
    setSelectedTypes((prev) =>
      prev.includes(type) ? prev.filter((t) => t !== type) : [...prev, type]
    )
  }

  const runSimulation = async () => {
    setIsRunning(true)
    setError(null)
    try {
      const typesToUse =
        selectedTypes.length > 0 ? selectedTypes : undefined
      const response = await api.runTestSimulation(sampleCount, typesToUse)
      const preds: SimResultItem[] = response?.predictions || []
      if (preds.length === 0) {
        throw new Error('The model returned no predictions for this simulation.')
      }
      setResults(preds)

      const avgConf =
        preds.length > 0
          ? preds.reduce((acc, p) => acc + p.confidence, 0) / preds.length
          : 0

      setSummary({
        total: response.samples_tested,
        attacks: response.detected_attacks,
        correctType: response.correctly_identified,
        detectionRate: response.attack_detection_rate,
        avgConfidence: avgConf,
      })

      const timestamp = new Date().toISOString()
      const records: DetectionRecord[] = preds.map((prediction, index) => ({
        id: prediction.prediction_id || `simulation-${Date.now()}-${index}`,
        timestamp,
        recordIndex: index + 1,
        sourceIp: 'Not provided',
        destinationIp: 'Not provided',
        predictedClass: prediction.predicted_class_name || 'Unknown',
        confidence: prediction.confidence,
        isAttack: prediction.is_attack,
        severity: prediction.severity,
        category: prediction.category || 'Unknown',
        topPredictions: prediction.top_predictions,
      }))
      onSimulationComplete(records)
    } catch (err: any) {
      setError(err.message || 'Simulation failed')
      setAutoMode(false)
    } finally {
      setIsRunning(false)
    }
  }

  useEffect(() => {
    if (!autoMode) return
    const timer = setInterval(() => {
      runSimulation()
    }, 3000)
    return () => clearInterval(timer)
  }, [autoMode, isRunning, sampleCount, selectedTypes])

  return (
    <div className="space-y-6">
      {/* Controls Card */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              XGBoost Attack Simulation
            </h2>
            <p className="text-sm text-slate-500">
              Test XGBoost with labeled flows from the held-out CIC-IDS2017 test set.
              This replays test data; it does not send network traffic.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={() => setAutoMode((v) => !v)}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition-colors ${
                autoMode
                  ? 'bg-amber-50 text-amber-700 border-amber-300 hover:bg-amber-100'
                  : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
              }`}
            >
              {autoMode ? (
                <>
                  <Square className="w-4 h-4 fill-current" />
                  Stop Auto-Stream
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4" />
                  Auto-Stream (3s)
                </>
              )}
            </button>

            <button
              onClick={runSimulation}
              disabled={isRunning || isLoadingTypes || attackTypes.length === 0}
              className="inline-flex items-center gap-2 px-5 py-2 rounded-lg text-sm font-medium text-white bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 transition-colors"
            >
              <Play className="w-4 h-4 fill-current" />
              {isRunning ? 'Classifying...' : 'Run Simulation'}
            </button>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {isLoadingTypes && (
          <div className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="w-4 h-4 animate-spin" />
            Loading labeled flows from data/test.csv...
          </div>
        )}

        {!isLoadingTypes && attackTypes.length === 0 && !error && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0" />
            No labeled attack flows are available in data/test.csv.
          </div>
        )}

        {/* Sample Count Slider */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <label className="text-sm font-medium text-slate-700">
              Batch Size
            </label>
            <span className="text-sm font-mono font-semibold text-indigo-600">
              {sampleCount} flows
            </span>
          </div>
          <input
            type="range"
            min={1}
            max={100}
            value={sampleCount}
            onChange={(e) => setSampleCount(Number(e.target.value))}
            className="w-full accent-indigo-600 cursor-pointer"
          />
        </div>

        {/* Attack Type Pills */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <label className="text-sm font-medium text-slate-700">
              Attack Types to Replay{' '}
              <span className="text-slate-400 font-normal">
                ({selectedTypes.length === 0 ? 'All types' : `${selectedTypes.length} selected`})
              </span>
            </label>
            {selectedTypes.length > 0 && (
              <button
                onClick={() => setSelectedTypes([])}
                className="text-xs text-indigo-600 hover:underline font-medium"
              >
                Reset to All
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {attackTypes.map((type) => {
              const active = selectedTypes.includes(type)
              return (
                <button
                  key={type}
                  onClick={() => toggleType(type)}
                  className={`px-3 py-1.5 rounded-full text-xs font-medium border transition-colors ${
                    active
                      ? 'bg-indigo-600 text-white border-indigo-600'
                      : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                  }`}
                >
                  {type} ({(sampleCounts[type] || 0).toLocaleString()})
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Summary Bar */}
      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
          <div className="bg-white rounded-xl border border-slate-200 p-4">
            <span className="text-xs text-slate-500">Samples Tested</span>
            <p className="text-xl font-bold text-slate-900 mt-1">
              {summary.total}
            </p>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4">
            <span className="text-xs text-slate-500">Attacks Detected</span>
            <p className="text-xl font-bold text-rose-600 mt-1">
              {summary.attacks}
            </p>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4">
            <span className="text-xs text-slate-500">Correct Attack Type</span>
            <p className="text-xl font-bold text-emerald-600 mt-1">
              {summary.correctType}
            </p>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4">
            <span className="text-xs text-slate-500">Detection Rate</span>
            <p className="text-xl font-bold text-rose-600 mt-1">
              {(summary.detectionRate * 100).toFixed(1)}%
            </p>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4">
            <span className="text-xs text-slate-500">Avg Confidence</span>
            <p className="text-xl font-bold text-indigo-600 mt-1">
              {(summary.avgConfidence * 100).toFixed(1)}%
            </p>
          </div>
        </div>
      )}

      {/* Results Table */}
      {results.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h3 className="text-base font-semibold text-slate-900">
              Labeled Test Flow Results
            </h3>
          </div>
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-500 text-xs uppercase sticky top-0">
                <tr>
                  <th className="px-5 py-3 font-medium">#</th>
                  <th className="px-5 py-3 font-medium">Expected Attack</th>
                  <th className="px-5 py-3 font-medium">Predicted Class</th>
                  <th className="px-5 py-3 font-medium">Detection</th>
                  <th className="px-5 py-3 font-medium">Family</th>
                  <th className="px-5 py-3 font-medium">Type Match</th>
                  <th className="px-5 py-3 font-medium">Confidence</th>
                  <th className="px-5 py-3 font-medium">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {results.map((r, i) => (
                  <tr key={i} className="hover:bg-slate-50">
                    <td className="px-5 py-2.5 text-slate-400 font-mono text-xs">
                      {i + 1}
                    </td>
                    <td className="px-5 py-2.5 font-medium text-slate-700">
                      {r.expected_class_name}
                    </td>
                    <td className="px-5 py-2.5 font-medium text-slate-900">
                      {r.predicted_class_name || r.predicted_class || 'Unknown'}
                    </td>
                    <td className="px-5 py-2.5">
                      <span
                        className={`inline-flex px-2 py-0.5 rounded-full text-xs font-medium ${
                          r.is_attack
                            ? 'bg-rose-100 text-rose-700'
                            : 'bg-emerald-100 text-emerald-700'
                        }`}
                      >
                        {r.is_attack ? 'Attack' : 'Benign'}
                      </span>
                    </td>
                    <td className="px-5 py-2.5 text-xs font-medium text-slate-700">
                      {r.category}
                    </td>
                    <td className="px-5 py-2.5">
                      <span className={`inline-flex px-2 py-0.5 rounded-full text-xs font-medium ${
                        r.type_correct ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'
                      }`}>
                        {r.type_correct ? 'Correct' : 'Different class'}
                      </span>
                    </td>
                    <td className="px-5 py-2.5 font-mono text-xs text-slate-700">
                      {(r.confidence * 100).toFixed(2)}%
                    </td>
                    <td className="px-5 py-2.5 capitalize text-xs text-slate-600">
                      {r.severity}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
