import { useEffect, useState } from 'react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Legend,
} from 'recharts'
import { CheckCircle2, Target, Award, Layers } from 'lucide-react'
import { api } from '../utils/api'

interface ModelTabProps {
  modelInfo: any
  activeModel?: string
}

interface ClassMetric {
  class_name: string
  precision: number
  recall: number
  f1_score: number
  support: number
}

export function ModelTab({ modelInfo, activeModel }: ModelTabProps) {
  const [importance, setImportance] = useState<
    Array<{ feature: string; importance: number }>
  >([])
  const [evaluation, setEvaluation] = useState<any>(null)

  useEffect(() => {
    api
      .getFeatureImportance(12)
      .then((data) => {
        if (Array.isArray(data)) setImportance(data)
      })
      .catch(() => {})

    api
      .getModelEvaluation()
      .then((data) => setEvaluation(data))
      .catch(() => {})
  }, [activeModel])

  const classes: string[] = modelInfo?.classes || evaluation?.class_names || []
  const perClass: ClassMetric[] = Array.isArray(evaluation?.per_class_metrics)
    ? evaluation.per_class_metrics
    : []

  const pct = (val: number | undefined) =>
    typeof val === 'number' ? `${(val * 100).toFixed(1)}%` : '—'

  const acc = evaluation?.overall_accuracy ?? evaluation?.accuracy ?? evaluation?.test_accuracy
  const macroF1 = evaluation?.macro_f1 ?? evaluation?.f1_macro ?? evaluation?.f1_score
  const macroPrec = evaluation?.macro_precision ?? evaluation?.precision_macro ?? evaluation?.precision
  const macroRec = evaluation?.macro_recall ?? evaluation?.recall_macro ?? evaluation?.recall

  return (
    <div className="space-y-6">
      {/* Evaluation KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 uppercase">
              Overall Accuracy
            </span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            {pct(acc)}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {modelInfo?.model_type || 'XGBoost'} • {classes.length || 15}{' '}
            classes
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 uppercase">
              Macro F1-Score
            </span>
            <Award className="w-4 h-4 text-indigo-600" />
          </div>
          <p className="mt-2 text-2xl font-bold text-indigo-600">
            {pct(macroF1)}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Weighted F1: {pct(evaluation?.weighted_f1)}
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 uppercase">
              Macro Precision
            </span>
            <Target className="w-4 h-4 text-amber-600" />
          </div>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            {pct(macroPrec)}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Weighted: {pct(evaluation?.weighted_precision)}
          </p>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 uppercase">
              Macro Recall
            </span>
            <Layers className="w-4 h-4 text-rose-600" />
          </div>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            {pct(macroRec)}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Weighted: {pct(evaluation?.weighted_recall)}
          </p>
        </div>
      </div>

      {/* Per-Class Performance Chart */}
      {perClass.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm">
          <h3 className="text-base font-semibold text-slate-900 mb-4">
            Per-Class Detection Performance (Precision / Recall / F1)
          </h3>
          <div className="h-80">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={perClass.map((c) => ({
                  name: c.class_name,
                  Precision: Number((c.precision * 100).toFixed(1)),
                  Recall: Number((c.recall * 100).toFixed(1)),
                  F1: Number((c.f1_score * 100).toFixed(1)),
                }))}
                margin={{ top: 5, right: 16, left: 0, bottom: 45 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis
                  dataKey="name"
                  tick={{ fontSize: 10, fill: '#64748b' }}
                  interval={0}
                  angle={-30}
                  textAnchor="end"
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fontSize: 11, fill: '#64748b' }}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#ffffff',
                    borderColor: '#e2e8f0',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Bar dataKey="Precision" fill="#4f46e5" radius={[4, 4, 0, 0]} />
                <Bar dataKey="Recall" fill="#10b981" radius={[4, 4, 0, 0]} />
                <Bar dataKey="F1" fill="#f59e0b" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Per-Class Metrics Table */}
      {perClass.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h3 className="text-base font-semibold text-slate-900">
              Detailed Class-by-Class Metrics
            </h3>
          </div>
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-500 text-xs uppercase sticky top-0">
                <tr>
                  <th className="px-6 py-3 font-medium">Class</th>
                  <th className="px-6 py-3 font-medium">Precision</th>
                  <th className="px-6 py-3 font-medium">Recall</th>
                  <th className="px-6 py-3 font-medium">F1-Score</th>
                  <th className="px-6 py-3 font-medium">Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {perClass.map((c) => (
                  <tr key={c.class_name} className="hover:bg-slate-50">
                    <td className="px-6 py-2.5 font-medium text-slate-900">
                      {c.class_name}
                    </td>
                    <td className="px-6 py-2.5 font-mono text-xs text-slate-700">
                      {(c.precision * 100).toFixed(1)}%
                    </td>
                    <td className="px-6 py-2.5 font-mono text-xs text-slate-700">
                      {(c.recall * 100).toFixed(1)}%
                    </td>
                    <td className="px-6 py-2.5 font-mono text-xs font-semibold text-indigo-600">
                      {(c.f1_score * 100).toFixed(1)}%
                    </td>
                    <td className="px-6 py-2.5 font-mono text-xs text-slate-500">
                      {c.support.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Feature Importance Chart */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 shadow-sm">
        <h3 className="text-base font-semibold text-slate-900 mb-4">
          Top 12 Most Important Features
        </h3>
        {importance.length === 0 ? (
          <div className="h-72 flex items-center justify-center text-sm text-slate-400">
            Feature importance data unavailable.
          </div>
        ) : (
          <div className="h-80">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={importance}
                layout="vertical"
                margin={{ top: 5, right: 24, left: 140, bottom: 5 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" tick={{ fontSize: 11, fill: '#64748b' }} />
                <YAxis
                  type="category"
                  dataKey="feature"
                  width={130}
                  tick={{ fontSize: 11, fill: '#334155' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#ffffff',
                    borderColor: '#e2e8f0',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar
                  dataKey="importance"
                  fill="#10b981"
                  radius={[0, 6, 6, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  )
}
