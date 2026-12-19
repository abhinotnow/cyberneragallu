import { CheckCircle2, Circle, File as FileIcon, Loader2, MinusCircle, XCircle } from 'lucide-react'

export const RISK_STYLES = {
  'High Risk': { text: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/40', bar: 'bg-red-500', dot: 'bg-red-500' },
  Suspicious: { text: 'text-amber-300', bg: 'bg-amber-400/10', border: 'border-amber-400/40', bar: 'bg-amber-400', dot: 'bg-amber-400' },
  'Low Risk Observed': { text: 'text-emerald-300', bg: 'bg-emerald-400/10', border: 'border-emerald-400/40', bar: 'bg-emerald-400', dot: 'bg-emerald-400' },
  Inconclusive: { text: 'text-slate-300', bg: 'bg-slate-400/10', border: 'border-slate-400/40', bar: 'bg-slate-400', dot: 'bg-slate-400' },
}

const SEVERITY = {
  critical: 'bg-red-600/20 text-red-300 ring-red-500/40',
  high: 'bg-red-500/15 text-red-300 ring-red-500/30',
  medium: 'bg-amber-400/15 text-amber-200 ring-amber-400/30',
  low: 'bg-sky-400/10 text-sky-200 ring-sky-400/25',
  info: 'bg-slate-400/10 text-slate-300 ring-slate-400/20',
}

export function SeverityPill({ severity }) {
  return (
    <span className={`inline-flex items-center rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ring-1 ${SEVERITY[severity] || SEVERITY.info}`}>
      {severity}
    </span>
  )
}

export function EvidenceChip({ id, onClick }) {
  return (
    <button
      type="button"
      onClick={() => onClick?.(id)}
      title="Show this evidence in the technical view"
      className="rounded bg-cyan-400/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 ring-1 ring-cyan-400/25 hover:bg-cyan-400/20"
    >
      {id}
    </button>
  )
}

export function StageIcon({ status }) {
  if (status === 'completed') return <CheckCircle2 className="h-5 w-5 text-emerald-400" aria-label="completed" />
  if (status === 'running') return <Loader2 className="spin h-5 w-5 text-cyan-300" aria-label="running" />
  if (status === 'failed') return <XCircle className="h-5 w-5 text-red-400" aria-label="failed" />
  if (status === 'skipped') return <MinusCircle className="h-5 w-5 text-slate-500" aria-label="skipped" />
  return <Circle className="h-5 w-5 text-slate-600" aria-label="pending" />
}

export function Section({ title, icon: Icon, children, right, className = '' }) {
  return (
    <section className={`card p-5 ${className}`}>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          {Icon && <Icon className="h-4 w-4 text-cyan-300" />}
          {title}
        </h3>
        {right}
      </div>
      {children}
    </section>
  )
}

export function Toggle({ checked, onChange, label, id }) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition-colors ${checked ? 'bg-cyan-500' : 'bg-slate-700'}`}
    >
      <span className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${checked ? 'translate-x-6' : 'translate-x-1'}`} />
    </button>
  )
}

export function AppIcon({ src, alt, size = 56, label }) {
  if (!src) {
    return (
      <div style={{ width: size, height: size }} className="flex shrink-0 flex-col items-center justify-center rounded-xl bg-slate-800 text-[10px] text-slate-500 ring-1 ring-slate-700">
        {label ? <><FileIcon className="h-6 w-6 text-slate-400" /><span className="mt-1 font-mono uppercase text-slate-400">{label}</span></> : 'no icon'}
      </div>
    )
  }
  return <img src={src} alt={alt} style={{ width: size, height: size }} className="rounded-xl bg-slate-800 object-contain ring-1 ring-slate-700" />
}

export const formatBytes = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`)
