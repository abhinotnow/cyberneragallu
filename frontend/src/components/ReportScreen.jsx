import { useState } from 'react'
import { AlertTriangle, BarChart3, Bot, Check, Loader2, ClipboardCopy, Download, EyeOff, FileJson, Info, ListChecks, RefreshCw, ShieldQuestion, Sparkles, Upload } from 'lucide-react'
import { reportDownloadUrl, reportPdfUrl } from '../api'
import { CategoryBars, RiskBand, SeverityBar, StatTiles, TopContributions } from './Charts'
import IdentityComparison from './IdentityComparison'
import TechnicalView from './TechnicalView'
import { AppIcon, EvidenceChip, RISK_STYLES, Section, formatBytes } from './ui'

export default function ReportScreen({ job, onNew, onToggleReanalyse, busy }) {
  const [tab, setTab] = useState('simple')
  const [highlight, setHighlight] = useState(null)
  const [copied, setCopied] = useState(false)
  const rep = job.report
  const ra = job.risk_assessment
  const risk = RISK_STYLES[ra.category] || RISK_STYLES.Inconclusive
  const nt = rep.non_technical
  const on = job.google_verification_enabled
  const isFile = (job.static_analysis.artifact || 'android_apk') !== 'android_apk'
  const fileShort = { elf: 'ELF', pe: 'EXE', macho: 'Mach-O', dex: 'DEX', script: 'Script', pdf: 'PDF', office: 'Office', java_archive: 'JAR', java_class: 'Class', archive: 'Archive', text: 'Text', binary: 'Binary' }[job.static_analysis.artifact]
  const allFindings = [...job.static_analysis.findings, ...(job.dynamic_analysis?.findings || []), ...(job.google_play?.findings || [])]

  const showEvidence = (id) => {
    setTab('technical')
    setHighlight(null)
    setTimeout(() => setHighlight(id), 0)
  }
  const copyHash = async () => {
    try { await navigator.clipboard.writeText(job.app.sha256); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { /* ignore */ }
  }

  return (
    <div className="mx-auto max-w-5xl px-4 pb-20 pt-8">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-[11px] font-bold tracking-[0.25em] text-cyan-300">CUDA CARTEL · SECURITY REPORT</p>
        <div className="flex flex-wrap gap-2">
          <button onClick={onNew} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800">
            <Upload className="h-3.5 w-3.5" /> Analyse Again
          </button>
          {!isFile && <button disabled={busy} onClick={() => onToggleReanalyse(!on)} className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/40 bg-cyan-400/10 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-400/20 disabled:opacity-50">
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'spin' : ''}`} /> Turn Verification {on ? 'OFF' : 'ON'} and Reanalyse
          </button>}
          <a href={reportPdfUrl(job.analysis_id)} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400">
            <Download className="h-3.5 w-3.5" /> Download PDF Report
          </a>
          <a href={reportDownloadUrl(job.analysis_id)} title="Raw machine-readable data" className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800">
            <FileJson className="h-3.5 w-3.5" /> JSON
          </a>
        </div>
      </div>

      {/* Header */}
      <div className="card grid gap-5 p-5 md:grid-cols-[1fr_280px]">
        <div className="flex min-w-0 gap-4">
          <AppIcon src={job.app.icon_url} alt={`${job.app.name} icon`} size={72} label={isFile ? fileShort : undefined} />
          <div className="min-w-0">
            <h1 className="break-anywhere text-2xl font-semibold text-white">{job.app.name || '(app name not resolved)'}</h1>
            {isFile
              ? <p className="break-anywhere text-sm text-slate-400">{job.app.file_type} · {formatBytes(job.app.size_bytes)}</p>
              : <p className="break-anywhere font-mono text-sm text-slate-400">{job.app.package_name} · v{job.app.version_name || '?'}</p>}
            <button onClick={copyHash} className="mt-1 inline-flex max-w-full items-center gap-1.5 font-mono text-[11px] text-slate-500 hover:text-slate-300" title="Copy SHA-256">
              <span className="truncate">SHA-256 {job.app.sha256}</span>
              {copied ? <Check className="h-3 w-3 shrink-0 text-emerald-400" /> : <ClipboardCopy className="h-3 w-3 shrink-0" />}
            </button>
            <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
              <span className={`rounded-md px-2 py-1 font-semibold ${on ? 'bg-cyan-400/15 text-cyan-200' : 'bg-slate-700/60 text-slate-200'}`}>{job.mode_label}</span>
              <span className={`inline-flex items-center gap-1 rounded-md px-2 py-1 ${rep.generated_by === 'llm' ? 'bg-violet-400/15 text-violet-200' : 'bg-slate-700/60 text-slate-300'}`}>
                {rep.generated_by === 'llm' ? <><Sparkles className="h-3 w-3" /> AI-assisted explanation</>
                  : job.ai_status === 'pending' ? <><Loader2 className="spin h-3 w-3" /> Rule-based report · AI explanation on its way…</>
                  : <><Bot className="h-3 w-3" /> Rule-based explanation</>}
              </span>
              {job.input_note && <span className="rounded-md bg-slate-700/60 px-2 py-1 text-slate-300">{job.input_note}</span>}
              {job.static_analysis.cached && <span className="rounded-md bg-slate-700/60 px-2 py-1 text-slate-300">Previously analysed: static results reused from {new Date(job.static_analysis.analysed_at).toLocaleString()}</span>}
            </div>
          </div>
        </div>
        <div className={`rounded-xl border p-4 ${risk.border} ${risk.bg}`}>
          <p className="label">Overall risk</p>
          <p className={`mt-1 text-2xl font-bold ${risk.text}`}>{ra.category}</p>
          <div className="mt-2"><RiskBand score={ra.score} category={ra.category} /></div>
          <p className="mt-1.5 text-xs text-slate-400">Evidence score {ra.score}/100 · {ra.contributions.length} weighted findings</p>
        </div>
      </div>

      {rep.llm_note && (
        <p className="mt-3 flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900/50 px-3 py-2 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {rep.llm_note}
        </p>
      )}

      {/* Tabs */}
      <div className="mt-6 inline-flex rounded-xl border border-slate-800 bg-slate-900/60 p-1" role="tablist">
        {[['simple', 'Simple View'], ['technical', 'Technical View']].map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
                  className={`rounded-lg px-4 py-2 text-sm font-medium ${tab === k ? 'bg-slate-700 text-white' : 'text-slate-400 hover:text-slate-200'}`}>
            {label}
          </button>
        ))}
      </div>

      <div className="mt-4 space-y-4">
        {tab === 'simple' ? (
          <>
            <Section title="What we found" icon={ShieldQuestion}>
              <p className={`text-lg font-semibold ${risk.text}`}>{nt.headline}</p>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">{nt.summary}</p>
              <p className="mt-3 text-sm leading-relaxed text-slate-400"><span className="font-medium text-slate-300">{isFile ? 'What the file appears able to do: ' : 'What the app appears to do: '}</span>{nt.what_the_app_appears_to_do}</p>
            </Section>

            <Section title="Risk breakdown" icon={BarChart3}>
              <StatTiles items={isFile ? [
                { label: 'Findings', value: allFindings.length },
                { label: 'Behaviour indicators', value: allFindings.filter((f) => f.type === 'behaviour').length },
                { label: 'Packing / structure', value: allFindings.filter((f) => f.type === 'configuration' || f.type === 'code').length },
                { label: 'URLs / IPs found', value: job.static_analysis.urls.length + job.static_analysis.ip_addresses.length },
              ] : [
                { label: 'Findings', value: allFindings.length },
                { label: 'Sensitive permissions', value: job.static_analysis.permissions.filter((p) => p.sensitive).length },
                { label: 'Exported components', value: job.static_analysis.components.filter((c) => c.exported).length },
                { label: 'URLs / IPs found', value: job.static_analysis.urls.length + job.static_analysis.ip_addresses.length },
              ]} />
              <div className="mt-5 grid gap-6 lg:grid-cols-2">
                <div>
                  <p className="label mb-3">Where the score comes from (points vs. category cap)</p>
                  <CategoryBars categoryPoints={ra.category_points} isFile={isFile} />
                </div>
                <div className="space-y-6">
                  <div>
                    <p className="label mb-3">Findings by severity</p>
                    <SeverityBar findings={allFindings} />
                  </div>
                  <div>
                    <p className="label mb-3">Biggest contributions (click an ID for the evidence)</p>
                    <TopContributions contributions={ra.contributions} onEvidence={showEvidence} limit={6} />
                  </div>
                </div>
              </div>
            </Section>

            <div className="grid gap-4 lg:grid-cols-2">
              <Section title="Main security concerns" icon={AlertTriangle}>
                {nt.key_concerns.length === 0 && <p className="text-sm text-slate-400">No significant concerns were found by the checks performed.</p>}
                <ul className="space-y-3">
                  {nt.key_concerns.map((c, i) => (
                    <li key={i} className="text-sm text-slate-300">
                      <p>{c.text}</p>
                      <div className="mt-1 flex flex-wrap gap-1">{c.evidence_ids.map((id) => <EvidenceChip key={id} id={id} onClick={showEvidence} />)}</div>
                    </li>
                  ))}
                </ul>
              </Section>
              <Section title="Recommended precautions" icon={ListChecks}>
                <ul className="space-y-2">
                  {nt.recommendations.map((r, i) => (
                    <li key={i} className="flex gap-2 text-sm text-slate-300"><Check className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" /><span className="break-anywhere">{r}</span></li>
                  ))}
                </ul>
              </Section>
            </div>

            {on && nt.identity_summary && (
              <Section title="App identity (Google Play)" icon={Info}>
                <p className="text-sm text-slate-300">{nt.identity_summary}</p>
              </Section>
            )}
          </>
        ) : (
          <TechnicalView job={job} highlight={highlight} />
        )}

        {/* Conditional Google comparison: rendered only in ON mode */}
        {on && <IdentityComparison job={job} onEvidence={showEvidence} />}

        <div className="grid gap-4 lg:grid-cols-2">
          <Section title="What was not checked" icon={EyeOff}>
            <ul className="list-disc space-y-1.5 pl-5 text-sm text-slate-400">{nt.not_performed.map((n) => <li key={n}>{n}</li>)}</ul>
          </Section>
          <Section title="Analysis limitations" icon={Info}>
            <ul className="list-disc space-y-1.5 pl-5 text-sm text-slate-400">{rep.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
          </Section>
        </div>
        <p className="text-center text-[11px] text-slate-600">Analysis {job.analysis_id} · completed {job.completed_at && new Date(job.completed_at).toLocaleString()}</p>
      </div>
    </div>
  )
}
