import { useState } from 'react'
import { motion } from 'motion/react'
import { Check, Copy } from 'lucide-react'
import { RISK, formatBytes, isFileArtifact } from '../../lib/format'
import { AppMark, Spinner, T } from '../kit'

/* Horizontal risk scale: documented thresholds, one marker. No gauge. */
export function RiskScale({ score, category }) {
  const r = RISK[category] || RISK.Inconclusive
  const pct = Math.max(0, Math.min(100, score))
  const zones = [
    { from: 0, to: 30, label: 'Low', cls: 'bg-good-soft' },
    { from: 30, to: 60, label: 'Suspicious', cls: 'bg-med-soft' },
    { from: 60, to: 100, label: 'High', cls: 'bg-crit-soft' },
  ]
  return (
    <div className="w-full" role="img" aria-label={`Risk score ${score} out of 100: ${category}. Thresholds: suspicious from 30, high from 60.`}>
      <div className="relative h-2.5">
        <div className="absolute inset-0 flex gap-[2px]">
          {zones.map((z) => <div key={z.label} className={`h-full ${z.cls} first:rounded-l-sm last:rounded-r-sm`} style={{ width: `${z.to - z.from}%` }} />)}
        </div>
        <motion.div initial={{ width: 0 }} animate={{ width: `${pct}%` }} transition={{ ...T.slow, delay: 0.1 }}
                    className={`absolute inset-y-0 left-0 rounded-l-sm ${r.bar} opacity-90`} style={{ maxWidth: '100%' }} />
        <motion.div initial={{ left: 0, opacity: 0 }} animate={{ left: `${pct}%`, opacity: 1 }} transition={{ ...T.slow, delay: 0.1 }}
                    className="absolute -top-1.5 -bottom-1.5 w-[2px] -translate-x-1/2 bg-ink" />
      </div>
      <div className="relative mt-2 h-4 font-mono text-[10px] text-ink-3 num">
        <span className="absolute left-0">0</span>
        <span className="absolute -translate-x-1/2" style={{ left: '30%' }}>30</span>
        <span className="absolute -translate-x-1/2" style={{ left: '60%' }}>60</span>
        <span className="absolute right-0">100</span>
      </div>
    </div>
  )
}

function Copyable({ value, label }) {
  const [done, setDone] = useState(false)
  const copy = async () => { try { await navigator.clipboard.writeText(value); setDone(true); setTimeout(() => setDone(false), 1400) } catch { /* clipboard blocked */ } }
  return (
    <button type="button" onClick={copy} title={`Copy ${label}`} className="group inline-flex max-w-full items-center gap-1.5 text-left">
      <span className="wrap-any font-mono text-[11.5px] text-ink-2 group-hover:text-ink">{value}</span>
      {done ? <Check className="h-3 w-3 shrink-0 text-good" /> : <Copy className="h-3 w-3 shrink-0 text-ink-3 opacity-0 transition-opacity group-hover:opacity-100" />}
    </button>
  )
}

export default function Verdict({ job }) {
  const ra = job.risk_assessment
  const rep = job.report
  const app = job.app
  const st = job.static_analysis
  const dyn = job.dynamic_analysis
  const r = RISK[ra.category] || RISK.Inconclusive
  const file = isFileArtifact(job)
  const explanation = rep.generated_by === 'llm'
    ? `AI-assisted · ${rep.llm_model || 'LLM'}`
    : job.ai_status === 'pending' ? 'Rule-based now · AI on its way' : 'Deterministic rules'

  const facts = [
    ['Format', file ? app.file_type : `Android app${app.version_name ? ` · v${app.version_name}` : ''}`],
    ['Size', formatBytes(app.size_bytes)],
    ['Static engine', st?.engine && `${st.engine}${st.cached ? ' · reused from cache' : ''}`],
    ['Runtime evidence', dyn?.status === 'completed' ? `${dyn.provider}${dyn.av_total ? ` · ${dyn.av_malicious}/${dyn.av_total} engines` : ''}` : 'None available'],
    !file && ['Google Play', job.google_verification_enabled ? 'Cross-verified' : 'Not requested'],
    ['Explanation', explanation],
  ].filter(Boolean)

  return (
    <header className="pt-8 pb-8 sm:pt-10">
      {/* identity line */}
      <div className="flex items-start gap-4">
        <AppMark src={app.icon_url} artifact={st?.artifact || app.artifact} size={56} alt={`${app.name} icon`} />
        <div className="min-w-0 flex-1">
          <p className="kicker">{job.mode_label}</p>
          <h1 className="wrap-any mt-1 text-[22px] font-semibold leading-tight tracking-[-0.015em] text-ink sm:text-[26px]">{app.name || '(name not resolved)'}</h1>
          {!file && app.package_name && <p className="wrap-any mt-0.5 font-mono text-[12.5px] text-ink-2">{app.package_name}</p>}
          <div className="mt-1.5"><Copyable value={app.sha256} label="SHA-256" /></div>
        </div>
      </div>

      {/* verdict */}
      <div className="mt-8 grid gap-x-12 gap-y-8 border-t border-ink pt-7 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
            <motion.p initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={T.slow}
                      className={`serif text-[44px] leading-[1.02] sm:text-[60px] ${r.text}`}>
              {r.word}.
            </motion.p>
            <p className="num text-ink-2"><span className="text-[28px] font-semibold tracking-tight text-ink">{ra.score}</span><span className="text-[14px]"> / 100</span></p>
          </div>
          <p className="mt-4 max-w-[62ch] text-[17px] leading-relaxed text-ink">{rep.non_technical.headline}</p>
          <div className="mt-7 max-w-[560px]"><RiskScale score={ra.score} category={ra.category} /></div>
          {ra.adjustment && (
            <p className="mt-5 max-w-[64ch] border-l-2 border-ink pl-3 text-[13.5px] leading-relaxed text-ink">
              <span className="font-medium">Why this category. </span>{ra.adjustment}
            </p>
          )}
          <p className="mt-3 max-w-[64ch] text-[12.5px] text-ink-3">
            Evidence score {ra.evidence_score ?? ra.score} from {ra.contributions.length} weighted item{ra.contributions.length === 1 ? '' : 's'}.
            {' '}{ra.rationale.find((x) => x.startsWith('Corroborated') || x.includes('cannot be trusted')) || ''}
          </p>
        </div>
        <dl className="self-start border-t border-rule lg:border-t-0 lg:border-l lg:pl-8">
          <p className="kicker mb-2 pt-4 lg:pt-0">What was analysed</p>
          {facts.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-4 border-b border-rule py-2 text-[13px] last:border-b-0">
              <dt className="text-ink-3">{k}</dt>
              <dd className="wrap-any text-right text-ink">
                {k === 'Explanation' && job.ai_status === 'pending' && rep.generated_by !== 'llm' && <Spinner className="mr-1.5 inline-block h-3 w-3 align-[-1px] text-accent" />}
                {v || '—'}
              </dd>
            </div>
          ))}
        </dl>
      </div>
      {job.input_note && <p className="mt-6 max-w-[80ch] border-l-2 border-rule-2 pl-3 text-[12.5px] text-ink-3">{job.input_note}</p>}
    </header>
  )
}
