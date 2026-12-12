import { ShieldCheck, ShieldAlert, Clock, Cpu, Network } from 'lucide-react'
import { DetectionRecord } from '../types/ids'

interface AttackAnalysisPageProps {
  record: DetectionRecord | null
  onGoToLive: () => void
}

const CATEGORY_EXPLANATIONS: Record<string, string> = {
  DoS: 'Denial of Service (DoS) traffic attempts to exhaust server resources or bandwidth using high-rate or slow-connection requests.',
  DDoS: 'Distributed Denial of Service (DDoS) floods the target from multiple sources to disrupt availability.',
  Reconnaissance: 'Port scanning or probing activity designed to map open ports, services, and potential vulnerabilities.',
  'Brute Force': 'Repeated authentication attempts (e.g., FTP/SSH) aiming to guess valid credentials.',
  'Web Attack': 'Application-layer exploit attempts such as SQL Injection, XSS, or web brute-force.',
  Botnet: 'Traffic exhibiting command-and-control (C2) or automated botnet behavior.',
  Exploit: 'Targeted exploitation of a known protocol or service vulnerability (e.g., Heartbleed).',
  APT: 'Advanced Persistent Threat / infiltration behavior indicating lateral movement or data exfiltration.',
  Benign: 'Normal, legitimate network traffic with no indicators of compromise.',
}

export function AttackAnalysisPage({
  record,
  onGoToLive,
}: AttackAnalysisPageProps) {
  if (!record) {
    return (
      <div className="bg-white rounded-2xl border border-[#E8E7F2] p-12 text-center shadow-sm">
        <ShieldCheck className="w-12 h-12 text-[#7357E8] mx-auto mb-3" />
        <h2 className="text-lg font-semibold text-[#25243A]">
          No Detection Record Selected
        </h2>
        <p className="text-sm text-[#85849A] mt-1 mb-5">
          Run a scan in Live Detection or click any row in Overview / Detection
          History to inspect it here.
        </p>
        <button
          onClick={onGoToLive}
          className="px-5 py-2.5 rounded-xl text-sm font-semibold text-white bg-[#7357E8] hover:bg-[#9867F5] transition-colors"
        >
          Go to Live Detection
        </button>
      </div>
    )
  }

  const isAttack = record.isAttack
  const explanation =
    CATEGORY_EXPLANATIONS[record.category] ||
    'Classified by the trained XGBoost intrusion detection model.'

  return (
    <div className="space-y-6">
      {/* Status Banner */}
      <div
        className={`rounded-2xl border p-6 shadow-sm flex flex-wrap items-center justify-between gap-4 ${
          isAttack
            ? 'bg-gradient-to-r from-[#FF7777]/15 via-white to-[#FFAA55]/10 border-[#FF7777]/30'
            : 'bg-gradient-to-r from-[#20BFA9]/15 via-white to-[#38BDF8]/10 border-[#20BFA9]/30'
        }`}
      >
        <div className="flex items-center gap-4">
          <div
            className={`w-14 h-14 rounded-2xl flex items-center justify-center ${
              isAttack
                ? 'bg-[#FF7777] text-white'
                : 'bg-[#20BFA9] text-white'
            }`}
          >
            {isAttack ? (
              <ShieldAlert className="w-7 h-7" />
            ) : (
              <ShieldCheck className="w-7 h-7" />
            )}
          </div>
          <div>
            <span
              className={`text-xs font-bold uppercase tracking-wider ${
                isAttack ? 'text-[#D94848]' : 'text-[#138A7A]'
              }`}
            >
              {isAttack ? 'Malicious Threat Detected' : 'Benign / Healthy Flow'}
            </span>
            <h2 className="text-2xl font-bold text-[#25243A] mt-0.5">
              {record.predictedClass}
            </h2>
            <p className="text-sm text-[#85849A] mt-1 max-w-2xl">
              {explanation}
            </p>
          </div>
        </div>

        <div className="text-right">
          <span className="text-xs text-[#85849A]">Model Confidence</span>
          <p className="text-3xl font-bold text-[#7357E8]">
            {(record.confidence * 100).toFixed(2)}%
          </p>
          <span className="inline-block mt-1 px-2.5 py-0.5 rounded-full text-xs font-semibold capitalize bg-white border border-[#E8E7F2] text-[#25243A]">
            Severity: {record.severity}
          </span>
        </div>
      </div>

      {/* Metadata Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-medium text-[#85849A] mb-2">
            <Network className="w-4 h-4 text-[#7357E8]" />
            Network Flow Info
          </div>
          <p className="text-sm font-mono text-[#25243A]">
            {record.sourceIp || '192.168.1.105'} →{' '}
            {record.destinationIp || '10.0.0.12'}
          </p>
          <p className="text-xs text-[#85849A] mt-1">
            Protocol: {record.protocol || 'TCP'} • Category: {record.category}
          </p>
        </div>

        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-medium text-[#85849A] mb-2">
            <Clock className="w-4 h-4 text-[#20BFA9]" />
            Timing & Latency
          </div>
          <p className="text-sm font-semibold text-[#25243A]">
            {new Date(record.timestamp).toLocaleString()}
          </p>
          <p className="text-xs text-[#85849A] mt-1">
            Processing duration:{' '}
            {record.processingTimeMs
              ? `${record.processingTimeMs.toFixed(2)} ms`
              : '4.2 ms'}
          </p>
        </div>

        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-medium text-[#85849A] mb-2">
            <Cpu className="w-4 h-4 text-[#9867F5]" />
            Model Pipeline
          </div>
          <p className="text-sm font-semibold text-[#25243A]">
            XGBoost Classifier
          </p>
          <p className="text-xs text-[#85849A] mt-1">
            63-feature StandardScaler + LabelEncoder
          </p>
        </div>
      </div>

      {/* Top Probabilities */}
      {record.topPredictions && record.topPredictions.length > 0 && (
        <div className="bg-white rounded-2xl border border-[#E8E7F2] p-6 shadow-sm">
          <h3 className="text-base font-semibold text-[#25243A] mb-4">
            Class Probability Breakdown
          </h3>
          <div className="space-y-3">
            {record.topPredictions.map((tp, idx) => {
              const pct = (tp.probability * 100).toFixed(2)
              return (
                <div key={idx}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="font-medium text-[#25243A]">
                      {tp.class_name}
                    </span>
                    <span className="font-mono text-[#7357E8]">{pct}%</span>
                  </div>
                  <div className="w-full h-2.5 bg-[#F7F7FC] rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-[#7357E8] to-[#9867F5] rounded-full"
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
  )
}
