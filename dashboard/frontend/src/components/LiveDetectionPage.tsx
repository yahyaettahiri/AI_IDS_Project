import { useEffect, useState, useRef } from 'react'
import {
  Upload,
  Play,
  Shuffle,
  Filter,
  AlertCircle,
  CheckCircle2,
  Loader2,
  FileSpreadsheet,
  ArrowRight,
} from 'lucide-react'
import { api } from '../utils/api'
import { DetectionRecord } from '../types/ids'

function parseCsvLine(line: string): string[] {
  const fields: string[] = []
  let field = ''
  let quoted = false

  for (let i = 0; i < line.length; i += 1) {
    const char = line[i]
    if (char === '"') {
      if (quoted && line[i + 1] === '"') {
        field += '"'
        i += 1
      } else {
        quoted = !quoted
      }
    } else if (char === ',' && !quoted) {
      fields.push(field.trim())
      field = ''
    } else {
      field += char
    }
  }

  fields.push(field.trim())
  return fields
}

interface LiveDetectionPageProps {
  onNewDetections: (records: DetectionRecord[]) => void
  onInspectRecord: (record: DetectionRecord) => void
  confidenceThreshold: number
}

export function LiveDetectionPage({
  onNewDetections,
  onInspectRecord,
  confidenceThreshold,
}: LiveDetectionPageProps) {
  const fileInputRef = useRef<HTMLInputElement>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [fileName, setFileName] = useState<string | null>(null)
  const [singleInput, setSingleInput] = useState<string>('')
  const [results, setResults] = useState<DetectionRecord[]>([])
  const [processingMs, setProcessingMs] = useState<number | null>(null)
  const [classFilter, setClassFilter] = useState<string>('all')
  const [severityFilter, setSeverityFilter] = useState<string>('all')
  const [featureColumns, setFeatureColumns] = useState<string[]>([])

  useEffect(() => {
    api.getFeatureColumns()
      .then((columns) => setFeatureColumns(columns))
      .catch((err) => setError(err.message || 'Could not load model features.'))
  }, [])

  const handleCsvUpload = async (file: File) => {
    setError(null)
    setFileName(file.name)
    setIsScanning(true)
    const t0 = performance.now()

    try {
      const text = await file.text()
      const lines = text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)

      if (lines.length < 2) {
        throw new Error('CSV file must contain a header row and at least one data row.')
      }

      const headers = parseCsvLine(lines[0].replace(/^\uFEFF/, ''))
      const srcIdx = headers.findIndex((h) => /src.*ip|source.*ip/i.test(h))
      const dstIdx = headers.findIndex((h) => /dst.*ip|dest.*ip/i.test(h))
      const protoIdx = headers.findIndex((h) => /protocol/i.test(h))
      const featureIndices = featureColumns.map((name) => headers.indexOf(name))
      const missingFeatures = featureColumns.filter((_, index) => featureIndices[index] < 0)

      if (featureColumns.length !== 63) {
        throw new Error('The XGBoost feature list is not available from the backend.')
      }
      if (missingFeatures.length > 0) {
        throw new Error(
          `CSV is missing ${missingFeatures.length} required model features: ${missingFeatures.slice(0, 5).join(', ')}`
        )
      }

      const featuresBatch: number[][] = []
      const metaRows: Array<{ src?: string; dst?: string; proto?: string }> = []

      const maxRows = Math.min(lines.length - 1, 200)
      for (let i = 1; i <= maxRows; i++) {
        const cols = parseCsvLine(lines[i])
        if (cols.length < headers.length) continue
        const vec = featureIndices.map((index) => {
          const value = cols[index]?.trim()
          return value === undefined || value === '' ? Number.NaN : Number(value)
        })
        if (vec.some((value) => !Number.isFinite(value))) continue

        featuresBatch.push(vec)
        metaRows.push({
          src: srcIdx >= 0 ? cols[srcIdx] : undefined,
          dst: dstIdx >= 0 ? cols[dstIdx] : undefined,
          proto: protoIdx >= 0 ? cols[protoIdx] : undefined,
        })
      }

      if (featuresBatch.length === 0) {
        throw new Error('No valid numeric flow records found in CSV.')
      }

      const flowMetadata = metaRows.map((row) => ({
        source_ip: row.src,
        destination_ip: row.dst,
        protocol: row.proto,
      }))
      const response = await api.predict(featuresBatch, 3, false, flowMetadata)
      const elapsed = Math.round(performance.now() - t0)
      setProcessingMs(elapsed)

      const preds = response?.predictions || []
      const records: DetectionRecord[] = preds.map((p: any, idx: number) => ({
        id: p.prediction_id || `${Date.now()}-${idx}`,
        timestamp: new Date().toISOString(),
        recordIndex: idx + 1,
        sourceIp: metaRows[idx]?.src || 'Not provided',
        destinationIp: metaRows[idx]?.dst || 'Not provided',
        protocol: metaRows[idx]?.proto || 'Unknown',
        predictedClass: p.predicted_class_name || 'Unknown',
        confidence: p.confidence ?? 0,
        isAttack: Boolean(p.is_attack) && (p.confidence ?? 1) >= confidenceThreshold,
        severity: p.severity || 'info',
        category: p.category || 'Unknown',
        processingTimeMs: elapsed / Math.max(1, preds.length),
        topPredictions: p.top_predictions || [],
        features: featuresBatch[idx],
      }))

      setResults(records)
      onNewDetections(records)
    } catch (err: any) {
      setError(err.message || 'Failed to analyze CSV file.')
    } finally {
      setIsScanning(false)
    }
  }

  const handleLoadSample = async () => {
    setError(null)
    try {
      const data = await api.generateAttackSamples(1)
      const sample: number[] = data?.samples?.[0]
      if (!sample) throw new Error('Could not generate sample flow.')
      setSingleInput(sample.map((v) => Number(v).toFixed(4)).join(', '))
    } catch (err: any) {
      setError(err.message || 'Failed to load sample.')
    }
  }

  const handleSinglePredict = async () => {
    setError(null)
    const values = singleInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map(Number)

    if (values.length === 0 || values.some(Number.isNaN)) {
      setError('Please enter valid comma-separated numeric features.')
      return
    }

    setIsScanning(true)
    const t0 = performance.now()
    try {
      const p = await api.predictSingle(values, 5)
      const elapsed = Math.round(performance.now() - t0)
      setProcessingMs(elapsed)

      const rec: DetectionRecord = {
        id: p.prediction_id || `${Date.now()}-0`,
        timestamp: new Date().toISOString(),
        recordIndex: 1,
        sourceIp: 'Not provided',
        destinationIp: 'Not provided',
        protocol: 'Unknown',
        predictedClass: p.predicted_class_name || 'Unknown',
        confidence: p.confidence ?? 0,
        isAttack: Boolean(p.is_attack) && (p.confidence ?? 1) >= confidenceThreshold,
        severity: p.severity || 'info',
        category: p.category || 'Unknown',
        processingTimeMs: elapsed,
        topPredictions: p.top_predictions || [],
        features: values,
      }

      setResults([rec])
      onNewDetections([rec])
    } catch (err: any) {
      setError(err.message || 'Prediction failed.')
    } finally {
      setIsScanning(false)
    }
  }

  const uniqueClasses = Array.from(new Set(results.map((r) => r.predictedClass)))
  const filteredResults = results.filter((r) => {
    if (classFilter !== 'all' && r.predictedClass !== classFilter) return false
    if (severityFilter !== 'all' && r.severity.toLowerCase() !== severityFilter) return false
    return true
  })

  const maliciousCount = results.filter((r) => r.isAttack).length

  return (
    <div className="space-y-6">
      {/* Input Section */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* CSV Upload Card */}
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2.5 mb-2">
              <div className="p-2 rounded-xl bg-[#EDE8FF] text-[#7357E8]">
                <FileSpreadsheet className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-[#25243A]">
                  Batch CSV Traffic Analysis
                </h2>
                <p className="text-xs text-[#85849A]">
                  Upload CICFlowMeter CSV (up to 200 rows per batch)
                </p>
              </div>
            </div>

            <div
              onClick={() => fileInputRef.current?.click()}
              className="mt-4 border-2 border-dashed border-[#D4D2E3] hover:border-[#7357E8] rounded-2xl p-8 text-center cursor-pointer transition-colors bg-[#F7F7FC]/60"
            >
              <Upload className="w-8 h-8 text-[#7357E8] mx-auto mb-2" />
              <p className="text-sm font-medium text-[#25243A]">
                {fileName ? fileName : 'Click to upload a CSV file'}
              </p>
              <p className="text-xs text-[#85849A] mt-1">
                Preprocessed & scaled automatically by the existing ML pipeline
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) handleCsvUpload(f)
                }}
              />
            </div>
          </div>
        </div>

        {/* Single Flow Card */}
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-[#25243A]">
                Single Flow Inspection
              </h2>
              <p className="text-xs text-[#85849A]">
                Paste 63 comma-separated features or load a sample
              </p>
            </div>
            <button
              onClick={handleLoadSample}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#EDE8FF] text-[#7357E8] hover:bg-[#E0D8FF] transition-colors"
            >
              <Shuffle className="w-3.5 h-3.5" />
              Load Sample
            </button>
          </div>

          <textarea
            rows={5}
            value={singleInput}
            onChange={(e) => setSingleInput(e.target.value)}
            placeholder="0.0, 125.4, 3.0, ..."
            className="w-full rounded-xl border border-[#E8E7F2] p-3 font-mono text-xs text-[#25243A] bg-[#F7F7FC] focus:outline-none focus:ring-2 focus:ring-[#7357E8]"
          />

          <button
            onClick={handleSinglePredict}
            disabled={isScanning || !singleInput.trim()}
            className="w-full inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white bg-[#7357E8] hover:bg-[#9867F5] disabled:opacity-50 transition-colors"
          >
            {isScanning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Scanning Flow...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                Analyze Single Flow
              </>
            )}
          </button>
        </div>
      </div>

      {/* Scanning Indicator */}
      {isScanning && (
        <div className="bg-[#EDE8FF] border border-[#9867F5]/30 rounded-2xl p-4 flex items-center gap-3 text-[#7357E8]">
          <Loader2 className="w-5 h-5 animate-spin" />
          <span className="text-sm font-semibold">
            AI Model is preprocessing features and scanning network traffic...
          </span>
        </div>
      )}

      {error && (
        <div className="bg-[#FF7777]/15 border border-[#FF7777]/30 rounded-2xl p-4 flex items-center gap-3 text-[#D94848] text-sm">
          <AlertCircle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Summary Strip */}
      {results.length > 0 && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="bg-white rounded-2xl border border-[#E8E7F2] p-4">
            <span className="text-xs text-[#85849A]">Analyzed Records</span>
            <p className="text-xl font-bold text-[#25243A] mt-1">
              {results.length}
            </p>
          </div>
          <div className="bg-white rounded-2xl border border-[#E8E7F2] p-4">
            <span className="text-xs text-[#85849A]">Malicious Detected</span>
            <p className="text-xl font-bold text-[#FF7777] mt-1">
              {maliciousCount}
            </p>
          </div>
          <div className="bg-white rounded-2xl border border-[#E8E7F2] p-4">
            <span className="text-xs text-[#85849A]">Normal Traffic</span>
            <p className="text-xl font-bold text-[#20BFA9] mt-1">
              {results.length - maliciousCount}
            </p>
          </div>
          <div className="bg-white rounded-2xl border border-[#E8E7F2] p-4">
            <span className="text-xs text-[#85849A]">Processing Time</span>
            <p className="text-xl font-bold text-[#7357E8] mt-1">
              {processingMs ?? 0} ms
            </p>
          </div>
        </div>
      )}

      {/* Results Table */}
      {results.length > 0 && (
        <div className="bg-white rounded-2xl border border-[#E8E7F2] shadow-sm overflow-hidden">
          <div className="px-6 py-4 border-b border-[#E8E7F2] flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold text-[#25243A]">
              Detection Results ({filteredResults.length})
            </h3>
            <div className="flex flex-wrap items-center gap-2">
              <Filter className="w-4 h-4 text-[#85849A]" />
              <select
                value={classFilter}
                onChange={(e) => setClassFilter(e.target.value)}
                className="border border-[#E8E7F2] rounded-xl px-3 py-1.5 text-xs font-medium text-[#25243A] bg-white"
              >
                <option value="all">All Classes</option>
                {uniqueClasses.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="border border-[#E8E7F2] rounded-xl px-3 py-1.5 text-xs font-medium text-[#25243A] bg-white"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="info">Info</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F7F7FC] text-[#85849A] text-xs uppercase sticky top-0">
                <tr>
                  <th className="px-5 py-3 font-medium">ID</th>
                  <th className="px-5 py-3 font-medium">Source IP</th>
                  <th className="px-5 py-3 font-medium">Destination IP</th>
                  <th className="px-5 py-3 font-medium">Protocol</th>
                  <th className="px-5 py-3 font-medium">Predicted Class</th>
                  <th className="px-5 py-3 font-medium">Confidence</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0EFF7]">
                {filteredResults.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => onInspectRecord(r)}
                    className="hover:bg-[#F7F7FC] cursor-pointer transition-colors"
                  >
                    <td className="px-5 py-3 font-mono text-xs text-[#85849A]">
                      #{r.recordIndex}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#25243A]">
                      {r.sourceIp}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#25243A]">
                      {r.destinationIp}
                    </td>
                    <td className="px-5 py-3 text-xs text-[#85849A]">
                      {r.protocol}
                    </td>
                    <td className="px-5 py-3 font-semibold text-[#25243A]">
                      {r.predictedClass}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#7357E8]">
                      {(r.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="px-5 py-3">
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium ${
                          r.isAttack
                            ? 'bg-[#FF7777]/15 text-[#D94848]'
                            : 'bg-[#20BFA9]/15 text-[#138A7A]'
                        }`}
                      >
                        {r.isAttack ? (
                          <AlertCircle className="w-3 h-3" />
                        ) : (
                          <CheckCircle2 className="w-3 h-3" />
                        )}
                        {r.isAttack ? 'Malicious' : 'Benign'}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-right">
                      <ArrowRight className="w-4 h-4 text-[#85849A] inline" />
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
