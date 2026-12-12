import { useState } from 'react'
import { Search, Download, Trash2, ChevronLeft, ChevronRight } from 'lucide-react'
import { DetectionRecord } from '../types/ids'

interface HistoryPageProps {
  history: DetectionRecord[]
  onInspectRecord: (record: DetectionRecord) => void
  onClearHistory: () => void
}

export function HistoryPage({
  history,
  onInspectRecord,
  onClearHistory,
}: HistoryPageProps) {
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<'all' | 'malicious' | 'benign'>('all')
  const [sortBy, setSortBy] = useState<'newest' | 'confidence'>('newest')
  const [page, setPage] = useState(1)
  const pageSize = 12

  const filtered = history
    .filter((r) => {
      if (statusFilter === 'malicious' && !r.isAttack) return false
      if (statusFilter === 'benign' && r.isAttack) return false
      if (search.trim()) {
        const q = search.toLowerCase()
        return (
          r.predictedClass.toLowerCase().includes(q) ||
          (r.sourceIp || '').toLowerCase().includes(q) ||
          (r.destinationIp || '').toLowerCase().includes(q)
        )
      }
      return true
    })
    .sort((a, b) => {
      if (sortBy === 'confidence') return b.confidence - a.confidence
      return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    })

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const paginated = filtered.slice((page - 1) * pageSize, page * pageSize)

  const handleExportCsv = () => {
    const headers = [
      'Timestamp',
      'Source IP',
      'Destination IP',
      'Protocol',
      'Predicted Class',
      'Confidence',
      'Severity',
      'Status',
    ]
    const rows = filtered.map((r) => [
      r.timestamp,
      r.sourceIp || '',
      r.destinationIp || '',
      r.protocol || '',
      r.predictedClass,
      (r.confidence * 100).toFixed(2) + '%',
      r.severity,
      r.isAttack ? 'Malicious' : 'Benign',
    ])
    const csv = [headers, ...rows].map((row) => row.join(',')).join('\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `ids_detection_history_${Date.now()}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="bg-white rounded-2xl border border-[#E8E7F2] p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-[#85849A] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              setPage(1)
            }}
            placeholder="Search by class, source IP, or destination IP..."
            className="w-full pl-9 pr-3 py-2 rounded-xl border border-[#E8E7F2] text-xs text-[#25243A] bg-[#F7F7FC] focus:outline-none focus:ring-2 focus:ring-[#7357E8]"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as any)
              setPage(1)
            }}
            className="border border-[#E8E7F2] rounded-xl px-3 py-2 text-xs font-medium text-[#25243A] bg-white"
          >
            <option value="all">All Status</option>
            <option value="malicious">Malicious Only</option>
            <option value="benign">Benign Only</option>
          </select>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as any)}
            className="border border-[#E8E7F2] rounded-xl px-3 py-2 text-xs font-medium text-[#25243A] bg-white"
          >
            <option value="newest">Newest First</option>
            <option value="confidence">Highest Confidence</option>
          </select>

          <button
            onClick={handleExportCsv}
            disabled={filtered.length === 0}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#EDE8FF] text-[#7357E8] hover:bg-[#E0D8FF] disabled:opacity-50 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>

          <button
            onClick={onClearHistory}
            disabled={history.length === 0}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#FF7777]/15 text-[#D94848] hover:bg-[#FF7777]/25 disabled:opacity-50 transition-colors"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="bg-white rounded-2xl border border-[#E8E7F2] shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#F7F7FC] text-[#85849A] text-xs uppercase">
              <tr>
                <th className="px-5 py-3 font-medium">Timestamp</th>
                <th className="px-5 py-3 font-medium">Record</th>
                <th className="px-5 py-3 font-medium">Predicted Class</th>
                <th className="px-5 py-3 font-medium">Confidence</th>
                <th className="px-5 py-3 font-medium">Severity</th>
                <th className="px-5 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F0EFF7]">
              {paginated.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-5 py-10 text-center text-sm text-[#85849A]"
                  >
                    No matching detection records.
                  </td>
                </tr>
              ) : (
                paginated.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => onInspectRecord(r)}
                    className="hover:bg-[#F7F7FC] cursor-pointer transition-colors"
                  >
                    <td className="px-5 py-3 text-xs text-[#85849A]">
                      {new Date(r.timestamp).toLocaleString()}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#25243A]">
                      #{r.recordIndex} ({r.sourceIp})
                    </td>
                    <td className="px-5 py-3 font-semibold text-[#25243A]">
                      {r.predictedClass}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#7357E8]">
                      {(r.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="px-5 py-3 capitalize text-xs text-[#25243A]">
                      {r.severity}
                    </td>
                    <td className="px-5 py-3">
                      <span
                        className={`inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium ${
                          r.isAttack
                            ? 'bg-[#FF7777]/15 text-[#D94848]'
                            : 'bg-[#20BFA9]/15 text-[#138A7A]'
                        }`}
                      >
                        {r.isAttack ? 'Malicious' : 'Benign'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-5 py-3 border-t border-[#E8E7F2] flex items-center justify-between text-xs text-[#85849A]">
          <span>
            Showing {paginated.length} of {filtered.length} records
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page === 1}
              className="p-1.5 rounded-lg border border-[#E8E7F2] disabled:opacity-40"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="font-medium text-[#25243A]">
              Page {page} / {totalPages}
            </span>
            <button
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page === totalPages}
              className="p-1.5 rounded-lg border border-[#E8E7F2] disabled:opacity-40"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
