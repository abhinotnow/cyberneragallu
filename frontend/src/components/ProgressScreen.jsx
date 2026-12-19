import { ArrowLeft, ShieldAlert } from 'lucide-react'
import { StageIcon } from './ui'

function duration(stage) {
  if (!stage.started_at || !stage.finished_at) return ''
  const ms = new Date(stage.finished_at) - new Date(stage.started_at)
  return ms < 1000 ? '<1s' : `${Math.round(ms / 1000)}s`
}

export default function ProgressScreen({ job, fileName, onBack }) {
  const failed = job?.status === 'failed'
  return (
    <div className="mx-auto max-w-2xl px-4 pb-16 pt-12">
      <p className="label mb-1">{job?.mode_label || 'Starting analysis'}</p>
      <h2 className="break-anywhere text-xl font-semibold text-white">{job?.app?.name || fileName || 'Analysing APK'}</h2>
      {job?.app?.package_name && <p className="font-mono text-xs text-slate-400">{job.app.package_name}</p>}

      <ol className="card mt-6 divide-y divide-slate-800">
        {(job?.stages || []).map((s) => (
          <li key={s.key} className="flex items-start gap-3 px-5 py-4">
            <StageIcon status={s.status} />
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-3">
                <p className={`text-sm font-medium ${s.status === 'pending' ? 'text-slate-500' : 'text-slate-100'}`}>{s.label}</p>
                <span className="text-[11px] uppercase tracking-wide text-slate-500">{s.status === 'running' ? 'in progress' : s.status}{duration(s) && ` · ${duration(s)}`}</span>
              </div>
              {s.detail && <p className="break-anywhere mt-1 text-xs text-slate-400">{s.detail}</p>}
            </div>
          </li>
        ))}
        {!job && <li className="px-5 py-4 text-sm text-slate-400">Uploading and validating the file…</li>}
      </ol>

      {failed && (
        <div role="alert" className="mt-5 rounded-xl border border-red-500/40 bg-red-500/10 p-4">
          <p className="flex items-center gap-2 text-sm font-semibold text-red-200"><ShieldAlert className="h-4 w-4" /> Analysis could not be completed</p>
          <p className="mt-1 text-sm text-red-200/80">{job.error}</p>
          <p className="mt-2 text-xs text-red-200/60">No findings are shown, because none were produced.</p>
        </div>
      )}
      {failed && (
        <button onClick={onBack} className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200 hover:bg-slate-800">
          <ArrowLeft className="h-4 w-4" /> Try another file
        </button>
      )}
    </div>
  )
}
