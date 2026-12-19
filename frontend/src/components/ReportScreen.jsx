import { useEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { Download, FileJson, RefreshCw } from 'lucide-react'
import { reportDownloadUrl, reportPdfUrl } from '../api'
import { deriveAttackPaths } from '../lib/chains'
import { SEVERITY_ORDER, allFindings, formatDate, isFileArtifact } from '../lib/format'
import { Button, EvidenceId, Section, Segmented, SevMark, Spinner, T } from './kit'
import AttackPaths from './report/AttackPaths'
import Composition from './report/Composition'
import Identity from './report/Identity'
import Ledger from './report/Ledger'
import Verdict from './report/Verdict'
import {
  AppConfig, Certificate, Correlation, Engines, ExportedComponents, FileStructure, Network, Permissions, Runtime,
  ScoreTable, Strings, TechSummary, correlationRows,
} from './report/Technical'

/* ── Briefing blocks ─────────────────────────────────────────────────────── */
function Found({ nt, isFile, sevOf, onOpen }) {
  return (
    <div className="grid gap-x-12 gap-y-8 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
      <div className="max-w-[68ch]">
        <p className="text-[16px] leading-[1.7] text-ink">{nt.summary}</p>
        {nt.what_the_app_appears_to_do && (
          <>
            <p className="kicker mt-6 mb-2">{isFile ? 'What the file appears able to do' : 'What the app appears to do'}</p>
            <p className="text-[14.5px] leading-relaxed text-ink-2">{nt.what_the_app_appears_to_do}</p>
          </>
        )}
      </div>
      {nt.key_concerns.length > 0 && (
        <div>
          <p className="kicker mb-2">Main concerns · {nt.key_concerns.length}</p>
          <ol className="divide-y divide-rule border-y border-rule">
            {nt.key_concerns.map((c, i) => (
              <li key={i} className="grid grid-cols-[14px_minmax(0,1fr)] gap-x-3 py-3">
                <span className="pt-[7px]"><SevMark level={sevOf(c.evidence_ids)} /></span>
                <div className="min-w-0">
                  <p className="text-[14px] leading-relaxed text-ink">{c.text}</p>
                  {c.evidence_ids.length > 0 && (
                    <p className="mt-1 flex flex-wrap gap-x-2">{c.evidence_ids.map((id) => <EvidenceId key={id} id={id} onOpen={onOpen} />)}</p>
                  )}
                </div>
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  )
}

function Actions({ list }) {
  return (
    <ol className="grid gap-x-12 md:grid-cols-2">
      {list.map((r, i) => (
        <li key={i} className="grid grid-cols-[28px_minmax(0,1fr)] border-t border-rule py-3">
          <span className="num pt-[2px] font-mono text-[11.5px] text-ink-3">{String(i + 1).padStart(2, '0')}</span>
          <span className="wrap-any text-[14px] leading-relaxed text-ink">{r}</span>
        </li>
      ))}
    </ol>
  )
}

function Limits({ notPerformed, limitations, note }) {
  const block = (title, items) => items.length > 0 && (
    <div>
      <p className="kicker mb-2">{title}</p>
      <ul className="space-y-1.5">{items.map((x) => <li key={x} className="flex gap-2 text-[13px] leading-relaxed text-ink-2"><span className="text-ink-3">—</span><span>{x}</span></li>)}</ul>
    </div>
  )
  return (
    <div className="grid gap-x-12 gap-y-6 md:grid-cols-2">
      {block('Not performed in this scan', notPerformed)}
      {block('Limitations of the method', [...(note ? [note] : []), ...limitations])}
    </div>
  )
}

/* ── screen ───────────────────────────────────────────────────────────────── */
export default function ReportScreen({ job, onToggleReanalyse, busy }) {
  const [mode, setMode] = useState('briefing')
  const [focus, setFocus] = useState(null)
  const [active, setActive] = useState(null)
  const bodyRef = useRef(null)

  const rep = job.report
  const nt = rep.non_technical
  const ra = job.risk_assessment
  const st = job.static_analysis
  const dyn = job.dynamic_analysis
  const on = job.google_verification_enabled
  const isFile = isFileArtifact(job)
  const findings = useMemo(() => allFindings(job), [job])
  const paths = useMemo(() => deriveAttackPaths(job), [job])
  const runtimeFindings = useMemo(() => (dyn?.status === 'completed' ? (dyn.findings || []).filter((f) => !['dyn:av_reputation', 'dyn:family'].includes(f.capability)) : []), [dyn])
  const corr = useMemo(() => (dyn?.status === 'completed' ? correlationRows(paths, runtimeFindings) : []), [paths, runtimeFindings, dyn])
  const sevOf = (ids) => {
    const hit = findings.filter((f) => ids.includes(f.evidence_id)).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])[0]
    return hit?.severity || 'info'
  }

  const openEvidence = (id) => { setMode('technical'); setFocus({ id, n: Date.now() }) }
  const switchMode = (m) => {
    setFocus(null)
    setMode(m)
    const top = bodyRef.current?.getBoundingClientRect().top
    if (top !== undefined && top < 0) window.scrollTo({ top: window.scrollY + top - 8, behavior: 'instant' })
  }

  // Sections are listed only when they have data. Nothing empty is rendered.
  const sections = useMemo(() => {
    const google = on && job.google_play && {
      id: 's-google', title: 'Google Play comparison',
      node: (
        <>
          {nt.identity_summary && <p className="mb-5 max-w-[72ch] text-[14.5px] leading-relaxed text-ink">{nt.identity_summary}</p>}
          <Identity job={job} onOpen={openEvidence} />
        </>
      ),
    }
    const pathsSec = paths.length > 0 && { id: 's-paths', title: 'How the findings connect', node: <AttackPaths paths={paths} onOpen={openEvidence} /> }
    const limits = (nt.not_performed.length > 0 || rep.limitations.length > 0 || rep.llm_note) && {
      id: 's-limits', title: 'What this analysis could not see',
      node: <Limits notPerformed={nt.not_performed} limitations={rep.limitations} note={mode === 'briefing' ? rep.llm_note : null} />,
    }
    if (mode === 'briefing') {
      return [
        { id: 's-found', title: 'What we found', node: <Found nt={nt} isFile={isFile} sevOf={sevOf} onOpen={openEvidence} /> },
        pathsSec,
        ra.contributions.length > 0 && { id: 's-score', title: `Why it scores ${ra.score}`, node: <Composition ra={ra} isFile={isFile} onOpen={openEvidence} /> },
        google,
        nt.recommendations.length > 0 && { id: 's-actions', title: 'What to do', node: <Actions list={nt.recommendations} /> },
        limits,
      ].filter(Boolean)
    }
    const d = st.file_details || {}
    const hasNet = st.urls.length + st.domains.length + st.ip_addresses.length > 0
    return [
      { id: 's-tsummary', title: 'Technical summary', node: <TechSummary rep={rep} onOpen={openEvidence} /> },
      pathsSec,
      corr.length > 0 && { id: 's-corr', title: 'Static ↔ runtime correlation', node: <Correlation rows={corr} dyn={dyn} onOpen={openEvidence} /> },
      ra.contributions.length > 0 && { id: 's-scoretable', title: `Score breakdown · ${ra.score}/100`, node: <ScoreTable ra={ra} onOpen={openEvidence} /> },
      findings.length > 0 && { id: 's-evidence', title: 'Evidence', node: <Ledger findings={findings} isFile={isFile} focus={focus} /> },
      !isFile && st.permissions.length > 0 && { id: 's-perms', title: 'Permissions', node: <Permissions perms={st.permissions} /> },
      !isFile && { id: 's-cert', title: 'Signing certificate', node: <Certificate c={st.certificate} /> },
      !isFile && st.components.some((c) => c.exported) && { id: 's-comp', title: 'Exported components', node: <ExportedComponents components={st.components} /> },
      !isFile && { id: 's-config', title: 'App identity & configuration', node: <AppConfig app={job.app} st={st} /> },
      isFile && { id: 's-structure', title: `File structure · ${d.format || job.app.file_type}`, node: <FileStructure job={job} /> },
      isFile && (d.strings_sample || []).length > 0 && { id: 's-strings', title: 'Notable strings', node: <Strings d={d} /> },
      hasNet && { id: 's-net', title: 'Network indicators', node: <Network st={st} /> },
      dyn?.status === 'completed' && { id: 's-runtime', title: 'Runtime & reputation', node: <Runtime dyn={dyn} /> },
      google,
      { id: 's-engines', title: 'Engines', node: <Engines st={st} rep={rep} /> },
      limits,
    ].filter(Boolean)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, job, paths, corr, findings, focus])

  // section rail: highlight the section in view
  const sectionKey = sections.map((s) => s.id).join('|')
  useEffect(() => {
    const ids = sectionKey.split('|')
    let raf = 0
    const update = () => {
      raf = 0
      const line = Math.min(280, window.innerHeight * 0.4)
      let cur = ids[0]
      for (const id of ids) {
        const el = document.getElementById(id)
        if (el && el.getBoundingClientRect().top <= line) cur = id
      }
      if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) cur = ids[ids.length - 1]
      setActive(cur)
    }
    const onScroll = () => { if (!raf) raf = requestAnimationFrame(update) }
    update()
    window.addEventListener('scroll', onScroll, { passive: true })
    window.addEventListener('resize', onScroll)
    return () => { window.removeEventListener('scroll', onScroll); window.removeEventListener('resize', onScroll); cancelAnimationFrame(raf) }
  }, [sectionKey])

  const jump = (id) => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })

  return (
    <div className="mx-auto w-full max-w-[1240px] px-5 pb-24 sm:px-8">
      <Verdict job={job} />

      {/* toolbar */}
      <div ref={bodyRef} className="sticky top-[52px] z-20 -mx-5 border-y border-rule bg-paper px-5 py-2.5 sm:-mx-8 sm:px-8">
        <div className="flex items-center justify-between gap-3">
          <Segmented label="Report view" value={mode} onChange={switchMode}
                     options={[{ value: 'briefing', label: 'Briefing' }, { value: 'technical', label: 'Technical' }]} />
          <div className="flex items-center gap-1.5 sm:gap-2">
            {job.ai_status === 'pending' && rep.generated_by !== 'llm' && (
              <span className="mr-1 hidden items-center gap-1.5 text-[12px] text-ink-3 md:inline-flex"><Spinner className="h-3 w-3 text-accent" /> AI explanation on its way</span>
            )}
            {!isFile && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => onToggleReanalyse(!on)}
                      title={`Run the analysis again ${on ? 'without' : 'with'} the Google Play check`} aria-label={`Re-run ${on ? 'without' : 'with'} Google Play`}>
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'spin' : ''}`} />
                <span className="hidden sm:inline">Re-run {on ? 'without' : 'with'} Google Play</span>
              </Button>
            )}
            <Button as="a" size="sm" variant="secondary" href={reportDownloadUrl(job.analysis_id)} title="Raw machine-readable result" aria-label="Download JSON">
              <FileJson className="h-3.5 w-3.5" /><span className="hidden sm:inline">JSON</span>
            </Button>
            <Button as="a" size="sm" variant="primary" href={reportPdfUrl(job.analysis_id)}>
              <Download className="h-3.5 w-3.5" /><span>PDF<span className="hidden sm:inline"> report</span></span>
            </Button>
          </div>
        </div>
      </div>

      <div className="grid gap-x-12 pt-2 lg:grid-cols-[176px_minmax(0,1fr)]">
        {/* rail */}
        <nav aria-label="Report sections" className="hidden lg:block">
          <ol className="sticky top-[128px] space-y-0.5 pt-7">
            {sections.map((s, i) => (
              <li key={s.id}>
                <button type="button" onClick={() => jump(s.id)}
                        className={`group flex w-full items-baseline gap-2.5 border-l py-1.5 pl-3 text-left text-[12.5px] leading-snug transition-colors duration-150 ${active === s.id ? 'border-ink text-ink' : 'border-rule text-ink-3 hover:border-ink-3 hover:text-ink-2'}`}>
                  <span className="num font-mono text-[10.5px]">{String(i + 1).padStart(2, '0')}</span>
                  <span>{s.title}</span>
                </button>
              </li>
            ))}
          </ol>
        </nav>

        <AnimatePresence mode="wait" initial={false}>
          <motion.main key={mode} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={T.fast} className="min-w-0">
            {sections.map((s, i) => (
              <Section key={s.id} id={s.id} n={String(i + 1).padStart(2, '0')} title={s.title} className={i === 0 ? 'border-t-0' : ''}>
                {s.node}
              </Section>
            ))}
            <p className="border-t border-rule pt-5 font-mono text-[11px] text-ink-3">
              Analysis {job.analysis_id} · completed {formatDate(job.completed_at)}
            </p>
          </motion.main>
        </AnimatePresence>
      </div>
    </div>
  )
}
