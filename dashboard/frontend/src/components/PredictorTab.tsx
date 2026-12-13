import { useEffect, useState } from 'react'
import { Shuffle, Send, RotateCcw, AlertCircle, CheckCircle2 } from 'lucide-react'
import { api } from '../utils/api'

export function PredictorTab() {
  const [featureNames, setFeatureNames] = useState<string[]>([])
  const [rawInput, setRawInput] = useState<string>('')
  const [loadingSample, setLoadingSample] = useState(false)
  const [predicting, setPredicting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<any>(null)

  useEffect(() => {
    api
      .getFeatureColumns()
      .then((cols) => {
        if (Array.isArray(cols)) setFeatureNames(cols)
      })
      .catch(() => {})
  }, [])

  const handleLoadSample = async () => {
    setLoadingSample(true)
    setError(null)
    try {
      const data = await api.generateAttackSamples(1)
      const sample: number[] = data?.samples?.[0]
      if (!sample || sample.length === 0) {
        throw new Error('Could not generate a sample flow.')
      }
      setRawInput(sample.map((v) => Number(v).toFixed(4)).join(', '))
      setResult(null)
    } catch (err: any) {
      setError(err.message || 'Failed to load sample')
    } finally {
      setLoadingSample(false)
    }
  }

  const handlePredict = async () => {
    setError(null)
    setResult(null)
    const values = rawInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map(Number)

    if (values.some(Number.isNaN) || values.length === 0) {
      setError('Please enter valid comma-separated numbers.')
      return
    }

    setPredicting(true)
    try {
      const res = await api.predictSingle(values, 5)
      setResult(res)
    } catch (err: any) {
      setError(err.message || 'Prediction failed')
    } finally {
      setPredicting(false)
    }
  }

  const handleReset = () => {
    setRawInput('')
    setResult(null)
    setError(null)
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Input Panel */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Single Flow Predictor
          </h2>
          <p className="text-sm text-slate-500">
            Paste {featureNames.length || 63} comma-separated feature values or
            load a random sample to test the model.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleLoadSample}
            disabled={loadingSample}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-100 text-slate-700 hover:bg-slate-200 disabled:opacity-50 transition-colors"
          >
            <Shuffle className="w-3.5 h-3.5" />
            {loadingSample ? 'Loading...' : 'Load Random Sample'}
          </button>

          <button
            onClick={handleReset}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 text-slate-600 hover:bg-slate-50 transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset
          </button>
        </div>

        <textarea
          rows={10}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          placeholder="0.0, 125.4, 3.0, ..."
          className="w-full rounded-lg border border-slate-200 p-3 font-mono text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-indigo-500"
        />

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          onClick={handlePredict}
          disabled={predicting || !rawInput.trim()}
          className="w-full inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg text-sm font-medium text-white bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 transition-colors"
        >
          <Send className="w-4 h-4" />
          {predicting ? 'Analyzing Flow...' : 'Predict Flow'}
        </button>
      </div>

      {/* Result Panel */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm">
        <h3 className="text-lg font-semibold text-slate-900 mb-4">
          Prediction Result
        </h3>

        {!result ? (
          <div className="h-64 flex items-center justify-center text-sm text-slate-400 text-center px-6">
            Load a sample or paste flow features on the left and click{' '}
            <strong className="mx-1 text-slate-600">Predict Flow</strong> to see
            the classification.
          </div>
        ) : (
          <div className="space-y-5">
            <div
              className={`p-4 rounded-xl border flex items-start justify-between ${
                result.is_attack
                  ? 'bg-rose-50 border-rose-200'
                  : 'bg-emerald-50 border-emerald-200'
              }`}
            >
              <div>
                <span className="text-xs font-medium uppercase tracking-wider text-slate-500">
                  Predicted Class
                </span>
                <p className="text-2xl font-bold text-slate-900 mt-1">
                  {result.predicted_class_name || result.predicted_class || 'Unknown'}
                </p>
              </div>
              {result.is_attack ? (
                <AlertCircle className="w-6 h-6 text-rose-600" />
              ) : (
                <CheckCircle2 className="w-6 h-6 text-emerald-600" />
              )}
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-xs text-slate-500">Confidence</span>
                <p className="text-lg font-mono font-bold text-indigo-600 mt-0.5">
                  {(result.confidence * 100).toFixed(2)}%
                </p>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-xs text-slate-500">Severity</span>
                <p className="text-lg font-semibold capitalize text-slate-900 mt-0.5">
                  {result.severity || 'N/A'}
                </p>
              </div>
            </div>

            {Array.isArray(result.top_predictions) &&
              result.top_predictions.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">
                    Top Probabilities
                  </h4>
                  <div className="space-y-2.5">
                    {result.top_predictions.map((item: any, idx: number) => {
                      const pct = (item.probability * 100).toFixed(2)
                      return (
                        <div key={idx}>
                          <div className="flex justify-between text-xs mb-1">
                            <span className="font-medium text-slate-700">
                              {item.class_name}
                            </span>
                            <span className="font-mono text-slate-500">
                              {pct}%
                            </span>
                          </div>
                          <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
                            <div
                              className="h-full bg-indigo-600 rounded-full"
                              style={{ width: `${Math.min(100, Number(pct))}%` }}
                            />
                          </div>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}
          </div>
        )}
      </div>
    </div>
  )
}
