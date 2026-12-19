// Report charts (dark surface). Palette: one series blue, reserved status colours with labels,
// text in text inks, 2px gaps between fills, rounded data-ends, hover tooltips, table view.
import { useState } from 'react'

const SERIES = '#338ced'
const TRACK = '#1e293b'
export const STATUS = { critical: '#dc3c3d', high: '#f18a59', medium: '#fbb315', low: '#84b9f3', info: '#9c9c9c' }
const ZONES = [
  { from: 0, to: 30, color: '#0aac23', label: 'Low risk observed', range: '0-29' },
  { from: 30, to: 60, color: '#fbb315', label: 'Suspicious', range: '30-59' },
  { from: 60, to: 100, color: '#dc3c3d', label: 'High risk', range: '60-100 (needs a strong indicator)' },
]
const CAPS = { permissions: 30, permission_combinations: 20, code_indicators: 25, configuration: 15, network: 15, scanner: 12, dynamic: 35, identity: 15 }
// Generic (non-APK) files: no permissions/components/Play identity; behaviour rules instead.
const FILE_CAPS = { behaviour: 45, behaviour_combinations: 25, code_indicators: 25, configuration: 15, network: 15, dynamic: 35 }
const CAT_LABEL = {
  permissions: 'Permissions', permission_combinations: 'Permission combos', code_indicators: 'Code indicators', configuration: 'Configuration',
  network: 'Network', scanner: 'Scanner (MobSF)', dynamic: 'Dynamic (sandbox)', identity: 'Identity (Play)', components: 'Exported components',
  behaviour: 'Behaviour indicators', behaviour_combinations: 'Behaviour combos',
}

function Tooltip({ tip }) {
  if (!tip) return null
  return (
    <div className="pointer-events-none absolute z-20 max-w-xs rounded-md border border-slate-700 bg-slate-950/95 px-2.5 py-1.5 text-xs text-slate-200 shadow-lg"
         style={{ left: tip.x, top: tip.y, transform: 'translate(-50%, calc(-100% - 8px))' }}>
      {tip.content}
    </div>
  )
}

function useTip() {
  const [tip, setTip] = useState(null)
  const bind = (content) => ({
    onMouseMove: (e) => {
      const box = e.currentTarget.closest('[data-chart]').getBoundingClientRect()
      setTip({ x: e.clientX - box.left, y: e.clientY - box.top, content })
    },
    onMouseLeave: () => setTip(null),
  })
  return [tip, bind]
}

function TableView({ head, rows }) {
  return (
    <details className="mt-2 text-xs text-slate-400">
      <summary className="cursor-pointer select-none hover:text-slate-200">View as table</summary>
      <table className="mt-2 w-full text-left">
        <thead><tr>{head.map((h) => <th key={h} className="border-b border-slate-800 py-1 font-medium text-slate-300">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className="border-b border-slate-800/60 py-1">{c}</td>)}</tr>)}</tbody>
      </table>
    </details>
  )
}

/** Score on the 0-100 band with the documented thresholds. */
export function RiskBand({ score, category }) {
  const s = Math.min(Math.max(score, 0), 100)
  return (
    <div aria-label={`Risk score ${score} of 100, ${category}`}>
      <div className="flex items-end justify-between">
        <p className="text-4xl font-bold tabular-nums text-white">{score}<span className="text-base font-medium text-slate-500">/100</span></p>
      </div>
      <div className="relative mt-3 h-3">
        <div className="flex h-full gap-[2px]">
          {ZONES.map((z) => (
            <div key={z.label} className="h-full rounded-sm" title={`${z.label}: ${z.range}`}
                 style={{ width: `${z.to - z.from}%`, background: z.color, opacity: s >= z.from && (s < z.to || (z.to === 100 && s === 100)) ? 0.95 : 0.25 }} />
          ))}
        </div>
        <div className="absolute -top-1 h-5 w-[3px] rounded bg-white shadow" style={{ left: `calc(${s}% - 1.5px)` }} />
      </div>
      <div className="mt-1.5 flex text-[10px] text-slate-500">
        {ZONES.map((z) => <span key={z.label} style={{ width: `${z.to - z.from}%` }}>{z.range.split(' ')[0]}</span>)}
      </div>
    </div>
  )
}

/** Points per category against each category's cap (single series, no legend). */
export function CategoryBars({ categoryPoints, isFile = false }) {
  const [tip, bind] = useTip()
  const rows = Object.entries(isFile ? FILE_CAPS : CAPS).map(([k, cap]) => ({ k, cap, v: categoryPoints[k] || 0 })).sort((a, b) => b.v - a.v || b.cap - a.cap)
  const max = Math.max(...rows.map((r) => r.cap))
  return (
    <div data-chart className="relative">
      <ul className="space-y-2">
        {rows.map((r) => (
          <li key={r.k} className="grid grid-cols-[120px_1fr_64px] items-center gap-2 text-xs" {...bind(<><b>{CAT_LABEL[r.k]}</b>: {r.v.toFixed(1)} of max {r.cap} points</>)}>
            <span className="truncate text-slate-300">{CAT_LABEL[r.k]}</span>
            <div className="relative h-3">
              <div className="absolute inset-y-0 left-0 rounded" style={{ width: `${(r.cap / max) * 100}%`, background: TRACK }} />
              {r.v > 0 && <div className="absolute inset-y-0 left-0 rounded" style={{ width: `${Math.max((r.v / max) * 100, 1)}%`, background: SERIES }} />}
            </div>
            <span className="tabular-nums text-slate-400">{r.v.toFixed(1)} / {r.cap}</span>
          </li>
        ))}
      </ul>
      <Tooltip tip={tip} />
      <TableView head={['Category', 'Points', 'Cap']} rows={rows.map((r) => [CAT_LABEL[r.k], r.v.toFixed(1), r.cap])} />
    </div>
  )
}

/** Findings split by severity: one segmented bar + legend with counts. */
export function SeverityBar({ findings }) {
  const [tip, bind] = useTip()
  const order = ['critical', 'high', 'medium', 'low', 'info']
  const counts = Object.fromEntries(order.map((s) => [s, findings.filter((f) => f.severity === s).length]))
  const total = findings.length || 1
  return (
    <div data-chart className="relative">
      <div className="flex h-4 gap-[2px] overflow-hidden rounded">
        {order.filter((s) => counts[s]).map((s) => (
          <div key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: STATUS[s] }} {...bind(<><b className="capitalize">{s}</b>: {counts[s]} finding{counts[s] === 1 ? '' : 's'} ({Math.round((counts[s] / total) * 100)}%)</>)} />
        ))}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-300">
        {order.map((s) => (
          <li key={s} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: STATUS[s] }} /><span className="capitalize">{s}</span><span className="tabular-nums text-slate-500">{counts[s]}</span></li>
        ))}
      </ul>
      <Tooltip tip={tip} />
    </div>
  )
}

/** Largest individual score contributions; the ID opens the evidence in the technical view. */
export function TopContributions({ contributions, onEvidence, limit = 8 }) {
  const [tip, bind] = useTip()
  const top = [...contributions].sort((a, b) => b.points - a.points).slice(0, limit)
  if (!top.length) return <p className="text-sm text-slate-400">No finding added points to the score.</p>
  const max = top[0].points
  return (
    <div data-chart className="relative">
      <ul className="space-y-2">
        {top.map((c) => (
          <li key={c.evidence_id} className="text-xs" {...bind(<><b>{c.evidence_id}</b> · {c.points} pts<br />{c.reason}</>)}>
            <div className="flex items-baseline justify-between gap-2">
              <button type="button" onClick={() => onEvidence(c.evidence_id)} className="min-w-0 truncate text-left text-slate-300 hover:text-white">
                <span className="font-mono text-cyan-300">{c.evidence_id}</span> {c.title}
              </button>
              <span className="shrink-0 tabular-nums text-slate-400">{c.points}</span>
            </div>
            <div className="mt-1 h-2 rounded" style={{ background: TRACK }}>
              <div className="h-full rounded" style={{ width: `${(c.points / max) * 100}%`, background: SERIES }} />
            </div>
          </li>
        ))}
      </ul>
      <Tooltip tip={tip} />
      <TableView head={['Evidence', 'Finding', 'Points']} rows={top.map((c) => [c.evidence_id, c.title, c.points])} />
    </div>
  )
}

/** Small stat tiles: counts that are a single number, not a chart. */
export function StatTiles({ items }) {
  return (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
      {items.map((it) => (
        <div key={it.label} className="rounded-lg border border-slate-800 bg-slate-900/50 px-3 py-2">
          <p className="text-xl font-semibold tabular-nums text-white">{it.value}</p>
          <p className="text-[11px] text-slate-400">{it.label}</p>
        </div>
      ))}
    </div>
  )
}
