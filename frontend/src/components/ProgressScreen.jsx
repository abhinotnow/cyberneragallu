import { useEffect, useState } from 'react'
import { motion } from 'motion/react'
import { ArrowLeft, Check, Minus, X } from 'lucide-react'
import { stageDuration } from '../lib/format'
import { Button, T } from './kit'

/* Real backend stages only: status, detail and timestamps come straight from the poll. */
function Marker({ status }) {
  if (status === 'completed') return <span className="flex h-5 w-5 items-center justify-center rounded-full bg-ink text-sheet"><Check className="h-3 w-3" strokeWidth={2.5} /></span>
  if (status === 'failed') return <span className="flex h-5 w-5 items-center justify-center rounded-full bg-crit text-white"><X className="h-3 w-3" strokeWidth={2.5} /></span>
  if (status === 'skipped') return <span className="flex h-5 w-5 items-center justify-center rounded-full border border-rule-2 bg-paper text-ink-3"><Minus className="h-3 w-3" /></span>
  if (status === 'running') return <span className="flex h-5 w-5 items-center justify-center rounded-full border-[1.5px] border-accent bg-sheet"><span className="pulse-dot h-2 w-2 rounded-full bg-accent" /></span>
  return <span className="h-5 w-5 rounded-full border border-rule-2 bg-sheet" />
}

const STATUS_TEXT = { running: 'In progress', completed: 'Done', skipped: 'Skipped', failed: 'Failed', pending: 'Waiting' }

export default function ProgressScreen({ job, fileName, onBack, error }) {
  const [now, setNow] = useState(Date.now())
  const running = job?.stages?.some((s) => s.status === 'running')
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [running])

  const stages = job?.stages || []
  const failed = job?.status === 'failed'
  const done = stages.filter((s) => s.status === 'completed' || s.status === 'skipped').length
  const current = stages.find((s) => s.status === 'running')

  return (
    <div className="mx-auto w-full max-w-[760px] px-5 pt-10 pb-20 sm:px-8 sm:pt-14">
      <p className="kicker">{failed ? 'Analysis stopped' : job?.mode_label || 'Starting analysis'}</p>
      <h1 className="wrap-any mt-2 text-[26px] font-semibold leading-tight tracking-[-0.015em] text-ink sm:text-[30px]">
        {job?.app?.name || fileName || 'Uploaded file'}
      </h1>
      {job?.app?.package_name && <p className="wrap-any mt-1 font-mono text-[12.5px] text-ink-2">{job.app.package_name}</p>}

      {/* stage counter: one segment per real stage */}
      {stages.length > 0 && (
        <div className="mt-8">
          <div className="flex items-baseline justify-between gap-4 text-[12.5px]">
            <span className="text-ink-2" aria-live="polite">{failed ? 'Stopped' : current ? current.label : done === stages.length ? 'Finishing' : 'Queued'}</span>
            <span className="num font-mono text-[11.5px] text-ink-3">{done} of {stages.length} stages</span>
          </div>
          <div className="mt-2 flex gap-1" aria-hidden>
            {stages.map((s) => (
              <span key={s.key} className={`h-1 flex-1 rounded-full transition-colors duration-300 ${
                s.status === 'completed' ? 'bg-ink' : s.status === 'skipped' ? 'bg-rule-2' : s.status === 'failed' ? 'bg-crit' : s.status === 'running' ? 'pulse-dot bg-accent' : 'bg-rule'}`} />
            ))}
          </div>
        </div>
      )}

      <ol className="mt-8">
        {stages.map((s, i) => (
          <motion.li key={s.key} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ ...T.base, delay: i * 0.03 }}
                     className="relative grid grid-cols-[20px_minmax(0,1fr)] gap-x-4 pb-6 last:pb-0">
            {i < stages.length - 1 && (
              <span aria-hidden className={`absolute left-[9.5px] top-6 bottom-1 w-px ${s.status === 'completed' || s.status === 'skipped' ? 'bg-ink/40' : 'bg-rule'}`} />
            )}
            <Marker status={s.status} />
            <div className="min-w-0 pt-px">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                <p className={`text-[14.5px] font-medium ${s.status === 'pending' ? 'text-ink-3' : 'text-ink'}`}>{s.label}</p>
                <p className="num font-mono text-[11px] text-ink-3">
                  <span className={s.status === 'running' ? 'text-accent' : s.status === 'failed' ? 'text-crit' : ''}>{STATUS_TEXT[s.status] || s.status}</span>
                  {stageDuration(s, now) && ` · ${stageDuration(s, now)}`}
                </p>
              </div>
              {s.detail && <p className="wrap-any mt-1 max-w-[62ch] text-[13px] leading-relaxed text-ink-2">{s.detail}</p>}
            </div>
          </motion.li>
        ))}
        {!job && (
          <li className="grid grid-cols-[20px_minmax(0,1fr)] gap-x-4">
            <Marker status="running" />
            <p className="pt-px text-[14.5px] text-ink">Uploading and validating the file…</p>
          </li>
        )}
      </ol>

      {error && !failed && <p role="status" className="mt-8 border-l-2 border-med pl-3 text-[13px] text-med">{error}. Retrying…</p>}

      {failed && (
        <div role="alert" className="mt-10 rounded-lg border border-crit/30 bg-crit-soft px-5 py-4">
          <p className="text-[14px] font-semibold text-crit">The analysis could not be completed</p>
          <p className="wrap-any mt-1 text-[13.5px] leading-relaxed text-ink">{job.error}</p>
          <p className="mt-2 text-[12.5px] text-ink-2">No findings are shown, because none were produced.</p>
          <Button className="mt-4" variant="secondary" onClick={onBack}><ArrowLeft className="h-4 w-4" /> Try another file</Button>
        </div>
      )}
      {!failed && <p className="mt-10 text-[12.5px] text-ink-3">The report opens on its own when the stages finish. The AI explanation may arrive a little later.</p>}
    </div>
  )
}
