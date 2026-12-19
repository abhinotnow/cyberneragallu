import { motion } from 'motion/react'
import { CAPS_APK, CAPS_FILE, CATEGORY_LABEL } from '../../lib/format'
import { EvidenceId, T } from '../kit'

/* Where the score comes from: one single-series bar per category (points against that category's cap),
   then the largest individual contributions. Text stays in ink; the bar is the only colour. */
const fmt = (v) => (Number.isInteger(v) ? String(v) : v.toFixed(1))

export default function Composition({ ra, isFile, onOpen }) {
  const caps = isFile ? CAPS_FILE : CAPS_APK
  const rows = Object.entries(ra.category_points || {})
    .filter(([, v]) => v > 0)
    .map(([k, v]) => ({ k, v, cap: caps[k] || Math.max(v, 10) }))
    .sort((a, b) => b.v - a.v)
  const top = [...ra.contributions].sort((a, b) => b.points - a.points).slice(0, 6)
  const sum = rows.reduce((s, r) => s + r.v, 0)

  return (
    <div className="grid gap-x-12 gap-y-8 lg:grid-cols-2">
      <div>
        <p className="kicker mb-3">Points by category · against each category's cap</p>
        <ul className="space-y-3">
          {rows.map((r, i) => (
            <li key={r.k} className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-1.5">
              <span className="text-[13px] text-ink">{CATEGORY_LABEL[r.k] || r.k.replace(/_/g, ' ')}</span>
              <span className="num font-mono text-[11.5px] text-ink-2"><span className="text-ink">{fmt(r.v)}</span> / {r.cap}</span>
              <div className="col-span-2 h-1.5 overflow-hidden rounded-full bg-paper-2" role="img" aria-label={`${fmt(r.v)} of ${r.cap} points`}>
                <motion.div initial={{ width: 0 }} animate={{ width: `${Math.min(100, (r.v / r.cap) * 100)}%` }}
                            transition={{ ...T.slow, delay: 0.04 * i }} className="h-full rounded-full bg-ink" />
              </div>
            </li>
          ))}
        </ul>
        <p className="mt-4 text-[12px] text-ink-3 num">
          Evidence score {fmt(sum)} after category caps.
          {ra.evidence_score != null && ra.score !== ra.evidence_score && ` Final score ${ra.score}: ${ra.decided_by === 'held' ? 'held at Suspicious' : 'raised by an external verdict'} (see the verdict above).`}
        </p>
      </div>
      <div>
        <p className="kicker mb-3">Largest single contributions</p>
        <ol className="divide-y divide-rule border-y border-rule">
          {top.map((c) => (
            <li key={c.evidence_id + c.title} className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 py-2.5">
              <div className="min-w-0">
                <p className="text-[13px] leading-snug text-ink">{c.title}</p>
                <p className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11.5px] text-ink-3">
                  <EvidenceId id={c.evidence_id} onOpen={onOpen} />
                  <span>{CATEGORY_LABEL[c.category] || c.category}</span>
                </p>
              </div>
              <span className="num self-start font-mono text-[13px] text-ink">+{fmt(c.points)}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  )
}
