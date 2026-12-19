import { useEffect, useMemo, useState } from 'react'
import { SEVERITY_ORDER, TYPE_LABEL, TYPE_LABEL_FILE, bySeverity } from '../../lib/format'
import { Disclosure, Sev, Segmented } from '../kit'

/* Evidence ledger: every finding, grouped by type, each row expandable to its raw evidence.
   `focus` = {id, n}: opens and scrolls to one evidence row (n re-triggers the same id). */
export default function Ledger({ findings, isFile, focus }) {
  const [open, setOpen] = useState(() => new Set())
  const [minSev, setMinSev] = useState('all')
  const [flash, setFlash] = useState(null)

  useEffect(() => {
    if (!focus?.id) return
    setMinSev('all')
    setOpen((s) => new Set(s).add(focus.id))
    setFlash(focus.id)
    const t1 = setTimeout(() => document.getElementById(`ev-${focus.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 60)
    const t2 = setTimeout(() => setFlash(null), 1800)
    return () => { clearTimeout(t1); clearTimeout(t2) }
  }, [focus])

  const visible = useMemo(() => findings.filter((f) => minSev === 'all' || SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[minSev]), [findings, minSev])
  const groups = useMemo(() => {
    const g = {}
    for (const f of [...visible].sort(bySeverity)) (g[f.type] ||= []).push(f)
    return Object.entries(g)
  }, [visible])

  const toggle = (id, v) => setOpen((s) => { const n = new Set(s); v ? n.add(id) : n.delete(id); return n })
  const allOpen = visible.length > 0 && visible.every((f) => open.has(f.evidence_id))

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Segmented size="sm" label="Filter by severity" value={minSev} onChange={setMinSev}
                   options={[{ value: 'all', label: `All ${findings.length}` }, { value: 'medium', label: 'Medium +' }, { value: 'high', label: 'High +' }]} />
        <button type="button" onClick={() => setOpen(allOpen ? new Set() : new Set(visible.map((f) => f.evidence_id)))}
                className="text-[12.5px] text-ink-2 underline decoration-rule-2 underline-offset-4 hover:text-ink hover:decoration-ink">
          {allOpen ? 'Collapse all' : 'Expand all'}
        </button>
      </div>
      {groups.length === 0 && <p className="text-[13px] text-ink-3">No findings at this severity.</p>}
      <div className="space-y-6">
        {groups.map(([type, list]) => (
          <div key={type}>
            <p className="kicker mb-1">{(isFile && TYPE_LABEL_FILE[type]) || TYPE_LABEL[type] || type} · {list.length}</p>
            <ul className="divide-y divide-rule border-y border-rule">
              {list.map((f) => (
                <li key={f.evidence_id} className={`-mx-2 px-2 transition-colors duration-500 ${flash === f.evidence_id ? 'bg-accent-soft' : ''}`}>
                  <Disclosure id={`ev-${f.evidence_id}`} open={open.has(f.evidence_id)} onToggle={(v) => toggle(f.evidence_id, v)}
                              summary={
                                <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 sm:grid-cols-[86px_74px_minmax(0,1fr)_auto] sm:items-baseline">
                                  <span className="font-mono text-[11.5px] text-accent">{f.evidence_id}</span>
                                  <Sev level={f.severity} className="sm:order-none" />
                                  <span className="col-span-2 text-[13.5px] leading-snug text-ink sm:col-span-1">{f.title}</span>
                                  <span className="hidden font-mono text-[10.5px] uppercase tracking-wider text-ink-3 sm:inline">{f.source}</span>
                                </div>
                              }>
                    <div className="sm:pl-[172px]">
                      <p className="max-w-[72ch] text-[13px] leading-relaxed text-ink-2">{f.description}</p>
                      {f.technical_evidence?.length > 0 && (
                        <pre className="scroll-thin mt-3 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border border-rule bg-paper-2 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-ink">{f.technical_evidence.join('\n')}</pre>
                      )}
                      <p className="mt-2 font-mono text-[10.5px] text-ink-3">
                        source {f.source}{f.capability ? ` · capability ${f.capability}` : ''}{f.weight != null ? ` · weight ${f.weight}` : ''}
                      </p>
                    </div>
                  </Disclosure>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  )
}
