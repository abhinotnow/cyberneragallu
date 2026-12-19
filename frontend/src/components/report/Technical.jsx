import { useState } from 'react'
import { ExternalLink } from 'lucide-react'
import { CATEGORY_LABEL, formatDate } from '../../lib/format'
import { EvidenceId, KV, Tag } from '../kit'

/* Technical-view building blocks. Each one is rendered only when its data exists (the caller checks). */

const th = 'kicker py-2 pr-4 text-left font-normal'

export function TechSummary({ rep, onOpen }) {
  return (
    <div className="max-w-[78ch]">
      <p className="text-[14.5px] leading-relaxed text-ink">{rep.technical.summary}</p>
      {rep.technical.points?.length > 0 && (
        <ul className="mt-4 divide-y divide-rule border-y border-rule">
          {rep.technical.points.map((p, i) => (
            <li key={i} className="grid gap-x-4 gap-y-1 py-2.5 sm:grid-cols-[minmax(0,1fr)_auto]">
              <span className="text-[13.5px] leading-relaxed text-ink-2">{p.text}</span>
              <span className="flex flex-wrap gap-x-2 sm:justify-end">{p.evidence_ids.map((id) => <EvidenceId key={id} id={id} onOpen={onOpen} />)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function ScoreTable({ ra, onOpen }) {
  return (
    <div>
      <div className="hidden sm:block">
        <table className="w-full border-collapse text-[13px]">
          <thead className="border-b border-ink"><tr><th className={th}>Evidence</th><th className={th}>Finding</th><th className={th}>Category</th><th className={`${th} text-right`}>Points</th></tr></thead>
          <tbody>
            {ra.contributions.map((c, i) => (
              <tr key={i} className="border-b border-rule align-top">
                <td className="py-2.5 pr-4"><EvidenceId id={c.evidence_id} onOpen={onOpen} /></td>
                <td className="py-2.5 pr-4"><p className="text-ink">{c.title}</p><p className="mt-0.5 text-[12px] text-ink-3">{c.reason}</p></td>
                <td className="py-2.5 pr-4 text-[12.5px] text-ink-2">{CATEGORY_LABEL[c.category] || c.category}</td>
                <td className="num py-2.5 text-right font-mono text-ink">+{Number.isInteger(c.points) ? c.points : c.points.toFixed(1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="divide-y divide-rule border-y border-rule sm:hidden">
        {ra.contributions.map((c, i) => (
          <li key={i} className="py-2.5">
            <div className="flex items-baseline justify-between gap-3"><EvidenceId id={c.evidence_id} onOpen={onOpen} /><span className="num font-mono text-[13px]">+{Number.isInteger(c.points) ? c.points : c.points.toFixed(1)}</span></div>
            <p className="mt-1 text-[13px] text-ink">{c.title}</p>
            <p className="text-[12px] text-ink-3">{CATEGORY_LABEL[c.category] || c.category} · {c.reason}</p>
          </li>
        ))}
      </ul>
      <ul className="mt-4 space-y-1.5 text-[12.5px] text-ink-2">
        {ra.rationale.map((r) => <li key={r} className="flex gap-2"><span className="text-ink-3">—</span><span>{r}</span></li>)}
      </ul>
      {ra.scoring_note && <p className="mt-3 max-w-[78ch] text-[12px] italic text-ink-3">{ra.scoring_note}</p>}
    </div>
  )
}

/* Static ↔ runtime correlation, built from the derived attack-path nodes plus runtime-only findings. */
export function correlationRows(paths, runtimeFindings) {
  const rows = new Map()
  for (const p of paths) {
    for (const n of p.nodes) {
      const r = rows.get(n.label) || { label: n.label, staticIds: new Set(), runtimeIds: new Set() }
      n.evidence.forEach((f) => r.staticIds.add(f.evidence_id))
      n.runtime.forEach((f) => r.runtimeIds.add(f.evidence_id))
      rows.set(n.label, r)
    }
  }
  const matched = new Set([...rows.values()].flatMap((r) => [...r.runtimeIds]))
  for (const f of runtimeFindings) {
    if (!matched.has(f.evidence_id)) rows.set(`rt-${f.evidence_id}`, { label: f.title, staticIds: new Set(), runtimeIds: new Set([f.evidence_id]), runtimeOnly: true })
  }
  return [...rows.values()]
}

export function Correlation({ rows, dyn, onOpen }) {
  return (
    <div>
      <p className="mb-4 max-w-[72ch] text-[13px] text-ink-2">
        Each capability found by static analysis, checked against the runtime report from <span className="font-medium text-ink">{dyn.provider}</span>.
        Antivirus verdicts are reputation, not behaviour, so they never count as an observation here.
      </p>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] border-b border-ink pb-2 sm:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <span className="kicker">Capability</span><span className="kicker hidden sm:block">Static evidence</span><span className="kicker text-right sm:text-left">Runtime</span>
      </div>
      <ul className="divide-y divide-rule border-b border-rule">
        {rows.map((r) => (
          <li key={r.label} className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 py-2.5 sm:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,1fr)]">
            <span className="text-[13px] text-ink">{r.label}</span>
            <span className="order-last col-span-2 flex flex-wrap gap-x-2 sm:order-none sm:col-span-1">
              {r.staticIds.size ? [...r.staticIds].map((id) => <EvidenceId key={id} id={id} onOpen={onOpen} />) : <span className="text-[12px] text-ink-3">{r.runtimeOnly ? 'runtime only' : '—'}</span>}
            </span>
            <span className="flex flex-wrap justify-end gap-x-2 sm:justify-start">
              {r.runtimeIds.size ? [...r.runtimeIds].map((id) => <EvidenceId key={id} id={id} onOpen={onOpen} />)
                : <span className="text-[12px] text-ink-3">not observed</span>}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function Permissions({ perms }) {
  const [all, setAll] = useState(false)
  const sorted = [...perms].sort((a, b) => Number(b.sensitive) - Number(a.sensitive))
  const shown = all ? sorted : sorted.slice(0, 14)
  const sensitive = perms.filter((p) => p.sensitive).length
  return (
    <div>
      <p className="mb-3 text-[13px] text-ink-2">{perms.length} requested · <span className="text-ink">{sensitive} sensitive</span></p>
      <div className="hidden grid-cols-[minmax(0,1.1fr)_150px_minmax(0,1.4fr)] gap-x-4 border-b border-ink pb-2 sm:grid">
        <span className="kicker">Permission</span><span className="kicker">Protection</span><span className="kicker">What it allows</span>
      </div>
      <ul className="divide-y divide-rule border-b border-rule">
        {shown.map((p) => (
          <li key={p.name} className="grid gap-x-4 gap-y-0.5 py-2 sm:grid-cols-[minmax(0,1.1fr)_150px_minmax(0,1.4fr)]">
            <span className="min-w-0">
              <span className="wrap-any font-mono text-[12px] text-ink">{p.short_name}</span>
              {p.sensitive && <Tag tone="high" className="ml-2 align-[1px] !py-0 !text-[10.5px]">sensitive</Tag>}
            </span>
            <span className="wrap-any font-mono text-[11px] text-ink-3">{p.protection_level.replace(/\|/g, '|\u200b')}</span>
            <span className="text-[12.5px] text-ink-2">{p.description || <span className="text-ink-3">—</span>}</span>
          </li>
        ))}
      </ul>
      {sorted.length > 14 && (
        <button type="button" onClick={() => setAll(!all)} className="mt-3 text-[12.5px] text-ink-2 underline decoration-rule-2 underline-offset-4 hover:text-ink">
          {all ? 'Show fewer' : `Show all ${sorted.length}`}
        </button>
      )}
    </div>
  )
}

export function Certificate({ c }) {
  return (
    <dl>
      <KV k="Signed" v={c.signed ? `Yes · ${c.schemes.join(', ')}` : 'No'} />
      <KV k="Subject" v={c.subject} mono />
      <KV k="Issuer" v={c.issuer} mono />
      <KV k="SHA-256 fingerprint" v={c.sha256_fingerprint} mono />
      <KV k="Validity" v={c.valid_from && `${c.valid_from} → ${c.valid_to}`} mono />
      <KV k="Self-signed" v={c.self_signed === null ? null : c.self_signed ? 'Yes' : 'No'} />
      <KV k="Debug certificate" v={c.debug_certificate ? 'Yes' : 'No'} />
      <KV k="Algorithm" v={c.signature_algorithm} mono />
    </dl>
  )
}

export function ExportedComponents({ components }) {
  const exported = components.filter((c) => c.exported)
  return (
    <div>
      <p className="mb-3 text-[13px] text-ink-2">{exported.length} of {components.length} components are reachable by other apps.</p>
      <ul className="scroll-thin max-h-[420px] divide-y divide-rule overflow-y-auto border-y border-rule">
        {exported.map((c) => (
          <li key={c.kind + c.name} className="py-2">
            <p className="wrap-any font-mono text-[12px] text-ink"><span className="mr-2 text-ink-3">{c.kind}</span>{c.name}</p>
            <p className="text-[12px] text-ink-3">{c.exported_reason}{c.permission ? ` · protected by ${c.permission}` : ' · no permission required'}</p>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function AppConfig({ app, st }) {
  return (
    <dl className="grid gap-x-10 lg:grid-cols-2">
      <div>
        <KV k="Package" v={app.package_name} mono />
        <KV k="Version" v={`${app.version_name || '?'} (${app.version_code ?? '?'})`} mono />
        <KV k="Min / target SDK" v={`${app.min_sdk ?? '?'} / ${app.target_sdk ?? '?'}`} mono />
        <KV k="SHA-256" v={app.sha256} mono />
        <KV k="SHA-1" v={app.sha1} mono />
        <KV k="MD5" v={app.md5} mono />
      </div>
      <div>
        {Object.entries(st.application_flags).map(([k, v]) => <KV key={k} k={k.replace(/_/g, ' ')} v={v === null ? 'not set' : String(v)} mono />)}
        <KV k="DEX files" v={st.dex_files.join(', ')} mono />
        <KV k="Native libraries" v={st.native_libraries.join(', ') || 'none'} mono />
      </div>
    </dl>
  )
}

export function Network({ st }) {
  return (
    <div className="space-y-5">
      {st.domains.length > 0 && (
        <div>
          <p className="kicker mb-2">Domains · {st.domains.length}</p>
          <ul className="flex flex-wrap gap-1.5">{st.domains.map((d) => <li key={d} className="wrap-any rounded-sm border border-rule bg-sheet px-1.5 py-0.5 font-mono text-[11.5px] text-ink">{d}</li>)}</ul>
        </div>
      )}
      {st.ip_addresses.length > 0 && (
        <div>
          <p className="kicker mb-2">Hard-coded IP addresses · {st.ip_addresses.length}</p>
          <ul className="flex flex-wrap gap-1.5">{st.ip_addresses.map((d) => <li key={d} className="rounded-sm border border-rule bg-sheet px-1.5 py-0.5 font-mono text-[11.5px] text-ink">{d}</li>)}</ul>
        </div>
      )}
      {st.urls.length > 0 && (
        <div>
          <p className="kicker mb-2">URLs · {st.urls.length}</p>
          <pre className="scroll-thin max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-rule bg-paper-2 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-ink">{st.urls.join('\n')}</pre>
        </div>
      )}
    </div>
  )
}

export function Runtime({ dyn }) {
  return (
    <div>
      <p className="max-w-[72ch] text-[13.5px] leading-relaxed text-ink">{dyn.message}</p>
      <dl className="mt-4 max-w-[640px]">
        <KV k="Provider" v={dyn.provider} />
        {dyn.av_total ? <KV k="Antivirus engines" v={`${dyn.av_malicious} of ${dyn.av_total} flagged this exact file`} /> : null}
        {dyn.score != null && <KV k="Sandbox score" v={`${dyn.score} / 10`} />}
        {dyn.family?.length > 0 && <KV k="Family labels" v={dyn.family.join(', ')} mono />}
        {dyn.tags?.length > 0 && <KV k="Tags" v={dyn.tags.join(', ')} mono />}
      </dl>
      {dyn.report_url && (
        <a href={dyn.report_url} target="_blank" rel="noreferrer noopener" className="mt-3 inline-flex items-center gap-1 text-[12.5px] text-accent hover:underline">
          Open the provider's report <ExternalLink className="h-3 w-3" />
        </a>
      )}
    </div>
  )
}

function DataTable({ table }) {
  return (
    <div className="min-w-0">
      <p className="kicker mb-2">{table.title} · {table.rows.length}</p>
      <div className="scroll-thin max-h-80 overflow-auto rounded-md border border-rule bg-sheet">
        <table className="w-full border-collapse text-[12px]">
          <thead className="sticky top-0 bg-sheet shadow-[inset_0_-1px_0_var(--color-rule-2)]">
            <tr>{table.columns.map((c) => <th key={c} className="whitespace-nowrap px-3 py-2 text-left font-mono text-[10.5px] font-normal uppercase tracking-wider text-ink-3">{c}</th>)}</tr>
          </thead>
          <tbody>
            {table.rows.map((r, i) => (
              <tr key={i} className="border-t border-rule align-top">
                {r.map((c, j) => (
                  <td key={j} className={`px-3 py-1.5 ${typeof c === 'number' ? 'num text-right font-mono' : j === 0 ? 'wrap-any font-mono text-ink' : 'wrap-any text-ink-2'}`}>
                    {typeof c === 'number' ? c.toLocaleString() : String(c)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export function FileStructure({ job }) {
  const d = job.static_analysis.file_details || {}
  const app = job.app
  return (
    <div>
      <dl className="grid gap-x-10 lg:grid-cols-2">
        <div>
          <KV k="File name" v={app.name} mono />
          <KV k="SHA-256" v={app.sha256} mono />
          <KV k="SHA-1" v={app.sha1} mono />
          <KV k="MD5" v={app.md5} mono />
        </div>
        <div>{(d.summary || []).map(([k, v]) => <KV key={k + v} k={k} v={v} mono />)}</div>
      </dl>
      {(d.tables || []).length > 0 && <div className="mt-6 grid gap-6 xl:grid-cols-2">{d.tables.map((t) => <DataTable key={t.title} table={t} />)}</div>}
    </div>
  )
}

export function Strings({ d }) {
  return (
    <div>
      <p className="mb-3 max-w-[72ch] text-[13px] text-ink-2">
        {d.strings_sample.length} of {(d.strings_total || 0).toLocaleString()} extracted strings match security-relevant patterns. Shown as data; nothing was executed.
      </p>
      <pre className="scroll-thin max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-md border border-rule bg-paper-2 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-ink">{d.strings_sample.join('\n')}</pre>
    </div>
  )
}

export function Engines({ st, rep }) {
  return (
    <div>
      <dl className="max-w-[720px]">
        <KV k="Static engine" v={`${st.engine}${st.cached ? ` · cached result from ${formatDate(st.analysed_at)}` : ''}`} />
        <KV k="Engines attempted" v={st.engines_attempted.join(', ')} mono />
        <KV k="Explanation" v={rep.generated_by === 'llm' ? `LLM · ${rep.llm_model}` : 'Deterministic rules'} />
      </dl>
      {(st.engine_notes.length > 0 || rep.llm_note) && (
        <ul className="mt-3 space-y-1 text-[12.5px] text-ink-3">
          {st.engine_notes.map((n) => <li key={n}>— {n}</li>)}
          {rep.llm_note && <li>— {rep.llm_note}</li>}
        </ul>
      )}
    </div>
  )
}
