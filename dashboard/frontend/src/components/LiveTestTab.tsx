import { useState } from 'react'
import { Terminal, Copy, Check, Radio, ShieldAlert } from 'lucide-react'
import { AlertItem } from './OverviewTab'

interface LiveTestTabProps {
  alerts: AlertItem[]
  wsConnected: boolean
}

export function LiveTestTab({ alerts, wsConnected }: LiveTestTabProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [lang, setLang] = useState<'curl' | 'python' | 'powershell'>('curl')

  const backendUrl =
    import.meta.env.VITE_API_URL?.replace('/api/v1', '') ||
    `${window.location.protocol}//${window.location.hostname}:8000`

  const sampleVector = Array(63).fill(0)
  sampleVector[0] = 80
  sampleVector[1] = 120000
  sampleVector[2] = 45
  sampleVector[4] = 18000

  const snippets: Record<'curl' | 'python' | 'powershell', string> = {
    curl: `# Run from Kali Linux or any terminal
curl -X POST "${backendUrl}/api/v1/predict/single?top_k=3" \\
  -H "Content-Type: application/json" \\
  -d '${JSON.stringify(sampleVector)}'`,
    python: `# Run with Python 3 (requests)
import requests

url = "${backendUrl}/api/v1/predict/single?top_k=3"
flow = ${JSON.stringify(sampleVector)}
res = requests.post(url, json=flow)
print(res.json())`,
    powershell: `# Run from Windows PowerShell
$body = '${JSON.stringify(sampleVector)}'
Invoke-RestMethod -Uri "${backendUrl}/api/v1/predict/single?top_k=3" \`
  -Method Post -ContentType "application/json" -Body $body`,
  }

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard.writeText(text)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(null), 2000)
  }

  return (
    <div className="space-y-6">
      {/* Instructions & Command Generator */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-indigo-50 text-indigo-600">
              <Terminal className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-900">
                External / Kali VM Attack Test
              </h2>
              <p className="text-sm text-slate-500">
                Send live network flow features from your terminal or Kali VM to
                test real-time IDS detection.
              </p>
            </div>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium border ${
              wsConnected
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : 'bg-amber-50 text-amber-700 border-amber-200'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            {wsConnected
              ? 'WebSocket Listening'
              : 'WebSocket Disconnected (Use Refresh)'}
          </span>
        </div>

        {/* Language Tabs */}
        <div className="flex items-center justify-between border-b border-slate-200">
          <div className="flex gap-2">
            {(['curl', 'python', 'powershell'] as const).map((t) => (
              <button
                key={t}
                onClick={() => setLang(t)}
                className={`px-3 py-2 text-xs font-medium border-b-2 capitalize transition-colors ${
                  lang === t
                    ? 'border-indigo-600 text-indigo-600'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                {t === 'curl' ? 'cURL (Kali / Linux)' : t}
              </button>
            ))}
          </div>
          <button
            onClick={() => handleCopy(lang, snippets[lang])}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 mb-1 rounded-lg text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-700 transition-colors"
          >
            {copiedKey === lang ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600" />
                Copied
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                Copy Command
              </>
            )}
          </button>
        </div>

        <pre className="bg-slate-900 text-slate-100 p-4 rounded-xl text-xs font-mono overflow-x-auto leading-relaxed">
          {snippets[lang]}
        </pre>

        <p className="text-xs text-slate-500">
          <strong>Tip:</strong> If you are running from a separate Kali VM,
          replace <code className="bg-slate-100 px-1 rounded">localhost</code>{' '}
          with your host machine&apos;s LAN IP address and ensure port{' '}
          <code className="bg-slate-100 px-1 rounded">8000</code> is reachable.
        </p>
      </div>

      {/* Live Incoming Detections */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-600" />
            <h3 className="text-base font-semibold text-slate-900">
              Live Incoming Detections ({alerts.length})
            </h3>
          </div>
          <span className="text-xs text-slate-400">
            Updates automatically when requests hit /api/v1/predict
          </span>
        </div>

        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-slate-500 text-xs uppercase sticky top-0">
              <tr>
                <th className="px-6 py-3 font-medium">Attack Type</th>
                <th className="px-6 py-3 font-medium">Severity</th>
                <th className="px-6 py-3 font-medium">Confidence</th>
                <th className="px-6 py-3 font-medium">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {alerts.length === 0 ? (
                <tr>
                  <td
                    colSpan={4}
                    className="px-6 py-10 text-center text-slate-400 text-sm"
                  >
                    Waiting for incoming traffic... Run the command above from
                    your terminal or Kali VM.
                  </td>
                </tr>
              ) : (
                alerts.slice(0, 25).map((a, idx) => (
                  <tr key={a.id || idx} className="hover:bg-slate-50">
                    <td className="px-6 py-3 font-medium text-slate-900">
                      {a.attack_type}
                    </td>
                    <td className="px-6 py-3 capitalize text-xs font-medium text-rose-600">
                      {a.severity}
                    </td>
                    <td className="px-6 py-3 font-mono text-xs text-slate-700">
                      {(a.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="px-6 py-3 text-xs text-slate-500">
                      {a.timestamp
                        ? new Date(a.timestamp).toLocaleTimeString()
                        : 'Just now'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
