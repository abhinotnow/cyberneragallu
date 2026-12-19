import { useEffect } from 'react'
import { Activity, BadgeCheck, Binary, Boxes, Calculator, FileKey2, FileSearch, KeyRound, Network, Quote, Settings2, Table2, Terminal } from 'lucide-react'
import { EvidenceChip, Section, SeverityPill } from './ui'

const TYPE_LABEL = {
  permission: 'Permissions', permission_combination: 'Permission combinations', component: 'Components', configuration: 'Configuration',
  certificate: 'Certificate', code: 'Code indicators', network: 'Network indicators', scanner: 'MobSF scanner', dynamic: 'Dynamic (sandbox)', identity: 'Identity (Google Play)',
  behaviour: 'Behaviour indicators',
}
const TYPE_LABEL_FILE = { code: 'Packing / obfuscation', configuration: 'Structure & disguise' }

function DataTable({ table }) {
  return (
    <div>
      <p className="label mb-1.5 flex items-center gap-1.5"><Table2 className="h-3.5 w-3.5" />{table.title}</p>
      <div className="max-h-72 overflow-auto rounded-lg border border-slate-800">
        <table className="w-full text-left text-[11px]">
          <thead className="sticky top-0 bg-slate-900 text-slate-500"><tr>{table.columns.map((c) => <th key={c} className="px-2 py-1.5 font-medium">{c}</th>)}</tr></thead>
          <tbody className="divide-y divide-slate-800/70">
            {table.rows.map((r, i) => (
              <tr key={i} className="align-top text-slate-300">
                {r.map((c, j) => <td key={j} className={`break-anywhere px-2 py-1 ${typeof c === 'number' ? 'text-right font-mono' : j === 0 ? 'font-mono' : ''}`}>{typeof c === 'number' ? c.toLocaleString() : String(c)}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function FileDetails({ job }) {
  const d = job.static_analysis.file_details || {}
  return (
    <>
      <Section title={`File details: ${d.format || job.app.file_type}`} icon={FileSearch}>
        <div className="grid gap-x-6 md:grid-cols-2">
          <div>
            <KV k="File name" v={job.app.name} />
            <KV k="SHA-256" v={job.app.sha256} />
            <KV k="SHA-1" v={job.app.sha1} />
            <KV k="MD5" v={job.app.md5} />
          </div>
          <div>{(d.summary || []).map(([k, v]) => <KV key={k + v} k={k} v={v} />)}</div>
        </div>
        {(d.tables || []).length > 0 && <div className="mt-4 grid gap-4 lg:grid-cols-2">{d.tables.map((t) => <DataTable key={t.title} table={t} />)}</div>}
      </Section>
      {(d.strings_sample || []).length > 0 && (
        <Section title={`Notable strings (${d.strings_sample.length} of ${(d.strings_total || 0).toLocaleString()} extracted)`} icon={Quote}>
          <p className="mb-2 text-xs text-slate-500">Text found inside the file that matches security-relevant patterns. It is shown as data and was never executed.</p>
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-black/40 p-2 font-mono text-[11px] text-slate-300">{d.strings_sample.join('\n')}</pre>
        </Section>
      )}
    </>
  )
}

function KV({ k, v }) {
  return (
    <div className="grid grid-cols-[170px_1fr] gap-3 py-1.5 text-sm">
      <span className="text-slate-400">{k}</span>
      <span className="break-anywhere font-mono text-xs text-slate-200">{v === null || v === undefined || v === '' ? '—' : String(v)}</span>
    </div>
  )
}

export default function TechnicalView({ job, highlight }) {
  useEffect(() => {
    if (highlight) document.getElementById(`ev-${highlight}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }, [highlight])
  const st = job.static_analysis
  const ra = job.risk_assessment
  const dyn = job.dynamic_analysis
  const rep = job.report
  const findings = [...(st?.findings || []), ...(dyn?.findings || []), ...(job.google_verification_enabled ? job.google_play.findings || [] : [])]
  const byType = findings.reduce((acc, f) => ((acc[f.type] ||= []).push(f), acc), {})
  const exported = (st?.components || []).filter((c) => c.exported)
  const isFile = (st?.artifact || 'android_apk') !== 'android_apk'

  return (
    <div className="space-y-4">
      <Section title="Technical summary" icon={Terminal}>
        <p className="text-sm text-slate-300">{rep.technical.summary}</p>
        {rep.technical.points?.length > 0 && (
          <ul className="mt-3 space-y-1.5">
            {rep.technical.points.map((p, i) => (
              <li key={i} className="flex flex-wrap items-start gap-2 text-sm text-slate-300">
                <span className="flex gap-1">{p.evidence_ids.map((id) => <EvidenceChip key={id} id={id} />)}</span>
                <span className="min-w-0 flex-1">{p.text}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Risk score breakdown: ${ra.score}/100 (${ra.category})`} icon={Calculator}>
        <div className="mb-3 flex flex-wrap gap-2">
          {Object.entries(ra.category_points).map(([k, v]) => (
            <span key={k} className="rounded-md bg-slate-800 px-2 py-1 font-mono text-[11px] text-slate-300">{k.replace(/_/g, ' ')}: {v}</span>
          ))}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500"><tr><th className="py-1.5 pr-3">Evidence</th><th className="pr-3">Finding</th><th className="pr-3">Category</th><th className="pr-3 text-right">Points</th><th>Why</th></tr></thead>
            <tbody className="divide-y divide-slate-800">
              {ra.contributions.map((c, i) => (
                <tr key={i} className="align-top text-slate-300">
                  <td className="py-1.5 pr-3"><EvidenceChip id={c.evidence_id} /></td>
                  <td className="pr-3">{c.title}</td>
                  <td className="pr-3 text-slate-400">{c.category.replace(/_/g, ' ')}</td>
                  <td className="pr-3 text-right font-mono">{c.points}</td>
                  <td className="text-slate-500">{c.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-slate-400">{ra.rationale.map((r) => <li key={r}>{r}</li>)}</ul>
        <p className="mt-2 text-xs italic text-slate-500">{ra.scoring_note}</p>
      </Section>

      <Section title={`All findings (${findings.length})`} icon={Binary}>
        {findings.length === 0 && <p className="text-sm text-slate-400">No findings were produced by the analysis engines.</p>}
        <div className="space-y-4">
          {Object.entries(byType).map(([type, list]) => (
            <div key={type}>
              <p className="label mb-1.5">{(isFile && TYPE_LABEL_FILE[type]) || TYPE_LABEL[type] || type}</p>
              <div className="space-y-1.5">
                {list.map((f) => (
                  <div key={f.evidence_id} id={`ev-${f.evidence_id}`}
                       className={`rounded-lg border p-3 transition-colors ${highlight === f.evidence_id ? 'border-cyan-400 bg-cyan-400/5' : 'border-slate-800 bg-slate-900/40'}`}>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-cyan-300">{f.evidence_id}</span>
                      <SeverityPill severity={f.severity} />
                      <span className="text-sm font-medium text-slate-100">{f.title}</span>
                      <span className="ml-auto text-[10px] uppercase tracking-wide text-slate-500">{f.source}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{f.description}</p>
                    {f.technical_evidence?.length > 0 && (
                      <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/40 p-2 font-mono text-[11px] text-slate-300">{f.technical_evidence.join('\n')}</pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </Section>

      {isFile ? <FileDetails job={job} /> : <div className="grid gap-4 lg:grid-cols-2">
        <Section title={`Permissions (${st.permissions.length})`} icon={KeyRound}>
          <div className="max-h-80 space-y-1 overflow-y-auto pr-1">
            {st.permissions.map((p) => (
              <div key={p.name} className="flex items-start justify-between gap-2 border-b border-slate-800/70 py-1.5 text-xs">
                <div className="min-w-0">
                  <p className={`break-anywhere font-mono ${p.sensitive ? 'text-amber-200' : 'text-slate-300'}`}>{p.short_name}</p>
                  {p.description && <p className="text-slate-500">{p.description}</p>}
                </div>
                <span className="shrink-0 text-[10px] uppercase text-slate-500">{p.protection_level}</span>
              </div>
            ))}
            {st.permissions.length === 0 && <p className="text-sm text-slate-400">No permissions requested.</p>}
          </div>
        </Section>

        <Section title="Certificate" icon={FileKey2}>
          <KV k="Signed" v={st.certificate.signed ? `yes (${st.certificate.schemes.join(', ')})` : 'no'} />
          <KV k="Subject" v={st.certificate.subject} />
          <KV k="Issuer" v={st.certificate.issuer} />
          <KV k="SHA-256 fingerprint" v={st.certificate.sha256_fingerprint} />
          <KV k="Valid" v={st.certificate.valid_from && `${st.certificate.valid_from} → ${st.certificate.valid_to}`} />
          <KV k="Self-signed" v={st.certificate.self_signed === null ? null : st.certificate.self_signed ? 'yes' : 'no'} />
          <KV k="Debug certificate" v={st.certificate.debug_certificate ? 'yes' : 'no'} />
          <KV k="Algorithm" v={st.certificate.signature_algorithm} />
        </Section>

        <Section title={`Exported components (${exported.length} of ${st.components.length})`} icon={Boxes}>
          <div className="max-h-72 space-y-1 overflow-y-auto pr-1">
            {exported.map((c) => (
              <div key={c.kind + c.name} className="border-b border-slate-800/70 py-1.5 text-xs">
                <p className="break-anywhere font-mono text-slate-200"><span className="text-slate-500">{c.kind}</span> {c.name}</p>
                <p className="text-slate-500">{c.exported_reason}{c.permission ? ` · protected by ${c.permission}` : ' · no permission'}</p>
              </div>
            ))}
            {exported.length === 0 && <p className="text-sm text-slate-400">No exported components.</p>}
          </div>
        </Section>

        <Section title="App identity & configuration" icon={Settings2}>
          <KV k="Package" v={job.app.package_name} />
          <KV k="Version" v={`${job.app.version_name} (${job.app.version_code})`} />
          <KV k="Min / target SDK" v={`${job.app.min_sdk ?? '?'} / ${job.app.target_sdk ?? '?'}`} />
          <KV k="SHA-256" v={job.app.sha256} />
          <KV k="SHA-1 / MD5" v={job.app.sha1 && `${job.app.sha1} / ${job.app.md5}`} />
          {Object.entries(st.application_flags).map(([k, v]) => <KV key={k} k={k.replace(/_/g, ' ')} v={v === null ? 'not set' : String(v)} />)}
          <KV k="DEX files" v={st.dex_files.join(', ')} />
          <KV k="Native libraries" v={st.native_libraries.join(', ') || 'none'} />
        </Section>
      </div>}

      <Section title={`Network indicators (${st.urls.length} URLs, ${st.ip_addresses.length} IPs)`} icon={Network}>
        <p className="label mb-1">Domains</p>
        <p className="break-anywhere mb-3 font-mono text-xs text-slate-300">{st.domains.join(', ') || 'none'}</p>
        <p className="label mb-1">Hardcoded IP addresses</p>
        <p className="mb-3 font-mono text-xs text-slate-300">{st.ip_addresses.join(', ') || 'none'}</p>
        <p className="label mb-1">URLs</p>
        <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded bg-black/40 p-2 font-mono text-[11px] text-slate-300">{st.urls.join('\n') || 'none'}</pre>
      </Section>

      <Section title="Dynamic analysis" icon={Activity}>
        <p className="text-sm text-slate-300">{dyn?.message}</p>
        {dyn?.status === 'completed' && (
          <div className="mt-2 text-xs text-slate-400">
            Provider: {dyn.provider} · score {dyn.score ?? '?'} / 10 {dyn.family?.length > 0 && `· family: ${dyn.family.join(', ')}`}
            {dyn.report_url && <> · <a className="text-cyan-300 hover:underline" href={dyn.report_url} target="_blank" rel="noreferrer noopener">sandbox report</a></>}
          </div>
        )}
      </Section>

      <Section title="Analysis engines" icon={BadgeCheck}>
        <KV k="Static engine" v={`${st.engine}${st.cached ? ` (cached result from ${st.analysed_at})` : ''}`} />
        <KV k="Engines attempted" v={st.engines_attempted.join(', ')} />
        {st.engine_notes.map((n) => <p key={n} className="text-xs text-slate-400">• {n}</p>)}
        <KV k="Report generated by" v={rep.generated_by === 'llm' ? `LLM (${rep.llm_model})` : 'Deterministic rules'} />
        {rep.llm_note && <p className="text-xs text-slate-400">• {rep.llm_note}</p>}
      </Section>
    </div>
  )
}
