import { useState } from 'react'
import { Sliders, Server, CheckCircle2, AlertCircle } from 'lucide-react'
import { api } from '../utils/api'

interface SettingsPageProps {
  confidenceThreshold: number
  onChangeThreshold: (val: number) => void
}

export function SettingsPage({
  confidenceThreshold,
  onChangeThreshold,
}: SettingsPageProps) {
  const [testing, setTesting] = useState(false)
  const [connStatus, setConnStatus] = useState<'idle' | 'ok' | 'error'>('idle')

  const testBackend = async () => {
    setTesting(true)
    try {
      await api.getModelInfo()
      setConnStatus('ok')
    } catch {
      setConnStatus('error')
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm space-y-5">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-xl bg-[#EDE8FF] text-[#7357E8]">
            <Sliders className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-[#25243A]">
              Detection Preferences
            </h2>
            <p className="text-xs text-[#85849A]">
              Configure confidence threshold for flagging malicious traffic
            </p>
          </div>
        </div>

        <div>
          <div className="flex items-center justify-between mb-2">
            <label className="text-sm font-medium text-[#25243A]">
              Minimum Attack Confidence Threshold
            </label>
            <span className="text-sm font-mono font-bold text-[#7357E8]">
              {(confidenceThreshold * 100).toFixed(0)}%
            </span>
          </div>
          <input
            type="range"
            min={0.1}
            max={0.95}
            step={0.05}
            value={confidenceThreshold}
            onChange={(e) => onChangeThreshold(Number(e.target.value))}
            className="w-full accent-[#7357E8] cursor-pointer"
          />
          <p className="text-xs text-[#85849A] mt-1">
            Predictions below this confidence will not be flagged as active
            malicious alerts in Live Detection.
          </p>
        </div>
      </div>

      <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-[#20BFA9]/15 text-[#20BFA9]">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-[#25243A]">
                Backend & Model Connection
              </h2>
              <p className="text-xs text-[#85849A]">
                FastAPI Inference Server (/api/v1)
              </p>
            </div>
          </div>

          <button
            onClick={testBackend}
            disabled={testing}
            className="px-4 py-2 rounded-xl text-xs font-semibold text-white bg-[#7357E8] hover:bg-[#9867F5] disabled:opacity-50 transition-colors"
          >
            {testing ? 'Checking...' : 'Test Connection'}
          </button>
        </div>

        {connStatus === 'ok' && (
          <div className="flex items-center gap-2 text-xs font-medium text-[#138A7A] bg-[#20BFA9]/15 px-3 py-2 rounded-xl">
            <CheckCircle2 className="w-4 h-4" />
            Backend API and XGBoost model are online and responding.
          </div>
        )}
        {connStatus === 'error' && (
          <div className="flex items-center gap-2 text-xs font-medium text-[#D94848] bg-[#FF7777]/15 px-3 py-2 rounded-xl">
            <AlertCircle className="w-4 h-4" />
            Could not reach backend API. Ensure FastAPI is running on port 8000.
          </div>
        )}
      </div>
    </div>
  )
}
