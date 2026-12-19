import { Fragment } from 'react'
import { ArrowRight, ArrowDown } from 'lucide-react'
import { PATH_STATUS } from '../../lib/chains'
import { EvidenceId, Sev } from '../kit'

/* status glyph: outline = potential, half = partially observed, filled = observed */
function StatusGlyph({ status }) {
  if (status === 'observed') return <span aria-hidden className="inline-block h-2.5 w-2.5 rounded-full bg-ink" />
  if (status === 'partial') return <span aria-hidden className="relative inline-block h-2.5 w-2.5 overflow-hidden rounded-full border border-ink"><span className="absolute inset-y-0 left-0 w-1/2 bg-ink" /></span>
  return <span aria-hidden className="inline-block h-2.5 w-2.5 rounded-full border border-dashed border-ink-2" />
}

export function PathLegend() {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-[12px] text-ink-3">
      {Object.entries(PATH_STATUS).map(([k, v]) => (
        <li key={k} className="inline-flex items-center gap-1.5" title={v.note}><StatusGlyph status={k} />{v.label}</li>
      ))}
    </ul>
  )
}

function Node({ node, onOpen }) {
  return (
    <div className={`relative min-w-0 flex-1 rounded-md border bg-sheet px-3 py-2.5 ${node.observed ? 'border-ink' : 'border-rule-2'}`}>
      <div className="flex items-start justify-between gap-2">
        <p className="text-[13px] font-medium leading-snug text-ink">{node.label}</p>
        <span className={`mt-0.5 shrink-0 font-mono text-[9.5px] uppercase tracking-wider ${node.observed ? 'text-ink' : 'text-ink-3'}`}>
          {node.observed ? 'Observed' : 'Found'}
        </span>
      </div>
      {node.items.length > 0 && (
        <p className="wrap-any mt-1 font-mono text-[10.5px] leading-relaxed text-ink-3">{node.items.map((p) => p.split('.').pop()).join(' · ')}</p>
      )}
      {(node.evidence.length > 0 || node.runtime.length > 0) && (
        <div className="mt-1.5 flex flex-wrap gap-x-1.5 gap-y-0.5">
          {node.evidence.slice(0, 4).map((f) => <EvidenceId key={f.evidence_id} id={f.evidence_id} onOpen={onOpen} />)}
          {node.runtime.slice(0, 3).map((f) => <EvidenceId key={f.evidence_id} id={f.evidence_id} onOpen={onOpen} />)}
        </div>
      )}
    </div>
  )
}

function Outcome({ text }) {
  return (
    <div className="min-w-0 flex-1 rounded-md border border-dashed border-rule-2 bg-transparent px-3 py-2.5">
      <p className="serif text-[16px] italic leading-snug text-ink-2">{text}</p>
      <p className="mt-1 font-mono text-[9.5px] uppercase tracking-wider text-ink-3">Potential outcome · not confirmed</p>
    </div>
  )
}

/* Tailwind needs literal class names: the flow turns horizontal at md for short paths, at lg for longer ones. */
const FLOW = {
  md: { row: 'md:flex-row md:items-stretch md:gap-0', w: 'md:w-7', right: 'md:block', down: 'md:hidden' },
  lg: { row: 'lg:flex-row lg:items-stretch lg:gap-0', w: 'lg:w-7', right: 'lg:block', down: 'lg:hidden' },
}

function Connector({ bp }) {
  const f = FLOW[bp]
  return (
    <div aria-hidden className={`flex shrink-0 items-center justify-center text-ink-3 ${f.w}`}>
      <ArrowRight className={`hidden h-3.5 w-3.5 ${f.right}`} strokeWidth={1.5} />
      <ArrowDown className={`h-3.5 w-3.5 ${f.down}`} strokeWidth={1.5} />
    </div>
  )
}

export default function AttackPaths({ paths, onOpen }) {
  return (
    <div>
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[62ch] text-[13px] text-ink-2">
          Individual signals that combine into a recognised attack pattern. These describe what the file <em>could</em> do; a path is only marked observed where a sandbox run recorded it.
        </p>
        <PathLegend />
      </div>
      <ol className="space-y-3">
        {paths.map((p) => (
          <li key={p.key} className="rounded-lg border border-rule bg-paper-2/60 p-3 sm:p-4">
            <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1.5">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-ink"><StatusGlyph status={p.status} />{PATH_STATUS[p.status].label}</span>
              <span className="text-rule-2">/</span>
              <h3 className="text-[14px] font-semibold text-ink">{p.combo.title}</h3>
              <span className="ml-auto flex items-center gap-3"><Sev level={p.combo.severity} /><EvidenceId id={p.combo.evidence_id} onOpen={onOpen} /></span>
            </div>
            <div className={`flex flex-col gap-1.5 ${FLOW[p.nodes.length >= 3 ? 'lg' : 'md'].row}`}>
              {p.nodes.map((n) => (
                <Fragment key={n.label}>
                  <Node node={n} onOpen={onOpen} />
                  <Connector bp={p.nodes.length >= 3 ? 'lg' : 'md'} />
                </Fragment>
              ))}
              <Outcome text={p.outcome} />
            </div>
          </li>
        ))}
      </ol>
    </div>
  )
}
