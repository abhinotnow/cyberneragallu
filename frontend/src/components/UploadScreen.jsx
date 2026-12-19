import { useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { ArrowRight, FolderOpen, KeyRound, Upload, X } from 'lucide-react'
import { getHealth } from '../api'
import { formatBytes } from '../lib/format'
import { Button, Spinner, Switch, T } from './kit'

const APK_LIKE = /\.(apk|xapk|apks|apkm|zip)$/i
const ARCHIVE = /\.(zip|xapk|apks|apkm)$/i

export default function UploadScreen({ onSubmit, busy, error }) {
  const [file, setFile] = useState(null)
  const [google, setGoogle] = useState(true)
  const [drag, setDrag] = useState(false)
  const [localError, setLocalError] = useState('')
  const [health, setHealth] = useState(null)
  const [password, setPassword] = useState('')
  const [choices, setChoices] = useState([])  // several analysable files found in a folder / multi-drop
  const input = useRef(null)
  const folderInput = useRef(null)

  useEffect(() => { getHealth().then(setHealth).catch(() => setHealth({ status: 'down' })) }, [])
  const maxMb = health?.limits?.max_upload_mb ?? 150

  const pick = (f) => {
    if (!f) return
    if (f.size === 0) { setLocalError(`"${f.name}" is empty, so there is nothing to analyse.`); setFile(null); return }
    if (f.size > maxMb * 1048576) { setLocalError(`"${f.name}" is ${formatBytes(f.size)}. The upload limit is ${maxMb} MB.`); setFile(null); return }
    setLocalError(''); setChoices([]); setPassword(''); setFile(f)
  }
  const pickMany = (files) => {
    if (files.length === 1) return pick(files[0])
    const ok = files.filter((f) => f.size > 0 && !isJunk(f.webkitRelativePath || f.relPath || f.name))
    if (ok.length === 0) { setFile(null); setChoices([]); setLocalError(files.length ? 'No non-empty files were found in that selection.' : ''); return }
    if (ok.length === 1) return pick(ok[0])
    setLocalError(''); setFile(null)
    // riskiest-looking file types first (apps, executables, scripts, macro documents), then by size
    setChoices(ok.sort((a, b) => rank(b.name) - rank(a.name) || b.size - a.size))
  }
  const onDrop = async (e) => {
    e.preventDefault(); setDrag(false)
    const items = [...(e.dataTransfer.items || [])].map((i) => i.webkitGetAsEntry?.()).filter(Boolean)
    if (items.some((it) => it.isDirectory)) pickMany((await Promise.all(items.map(walkEntry))).flat())
    else pickMany([...(e.dataTransfer.files || [])])
  }

  const deps = health?.dependencies
  const err = localError || error
  const googleApplies = !file || APK_LIKE.test(file.name)

  return (
    <div className="mx-auto grid w-full max-w-[1240px] gap-x-16 gap-y-10 px-5 pt-10 pb-20 sm:px-8 sm:pt-14 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:grid-rows-[auto_1fr]">
      {/* intro */}
      <div className="max-w-[520px]">
        <p className="kicker">Static, reputation &amp; runtime evidence</p>
        <h1 className="serif mt-3 text-[40px] leading-[1.05] text-ink sm:text-[52px]">
          Know what a file can do <em className="text-ink-2">before</em> anyone runs it.
        </h1>
        <p className="mt-5 text-[15px] leading-relaxed text-ink-2">
          Android apps, Windows and Linux programs, scripts, PDFs, Office documents and archives. Every conclusion in the report links back to the evidence that produced it.
        </p>
      </div>

      {/* intake */}
      <section aria-label="Upload a file" className="lg:col-start-2 lg:row-span-2 lg:row-start-1">
        <div className="rounded-lg border border-rule bg-sheet shadow-[0_1px_2px_rgba(24,24,27,.04)]">
          <div
            role="button" tabIndex={0} aria-label="Choose a file to analyse, or drop one here"
            onClick={() => input.current?.click()}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.current?.click() } }}
            onDragOver={(e) => { e.preventDefault(); setDrag(true) }}
            onDragLeave={() => setDrag(false)}
            onDrop={onDrop}
            className={`grid-paper m-2 flex cursor-pointer flex-col items-center justify-center rounded-md border border-dashed px-6 py-12 text-center transition-colors duration-200 sm:py-14 ${drag ? 'border-accent bg-accent-soft' : 'border-rule-2 hover:border-ink-3'}`}
          >
            <span className={`flex h-10 w-10 items-center justify-center rounded-full border bg-sheet transition-colors ${drag ? 'border-accent text-accent' : 'border-rule-2 text-ink-2'}`}>
              <Upload className="h-4 w-4" strokeWidth={1.75} />
            </span>
            <p className="mt-4 text-[15px] font-medium text-ink">{drag ? 'Release to add' : 'Drop a file, a ZIP or a folder'}</p>
            <p className="mt-1 text-[13px] text-ink-3">or <span className="text-accent underline underline-offset-4">browse your files</span></p>
            <p className="mt-5 max-w-[46ch] font-mono text-[10.5px] leading-relaxed text-ink-3">
              APK · XAPK · EXE · DLL · ELF · Mach-O · scripts · PDF · Office · JAR · ZIP (incl. password-protected) · up to {maxMb} MB
            </p>
            <input ref={input} type="file" multiple className="hidden" onChange={(e) => { pickMany([...(e.target.files || [])]); e.target.value = '' }} />
            <input ref={folderInput} type="file" webkitdirectory="" directory="" multiple className="hidden" onChange={(e) => { pickMany([...(e.target.files || [])]); e.target.value = '' }} />
          </div>
          <div className="flex items-center justify-between gap-3 px-4 pb-2 text-[12.5px]">
            <button type="button" onClick={() => folderInput.current?.click()} className="inline-flex items-center gap-1.5 rounded-sm py-1 text-ink-2 hover:text-ink">
              <FolderOpen className="h-3.5 w-3.5" /> Choose a folder
            </button>
            <span className="text-right text-ink-3">Analysed in memory · never executed</span>
          </div>

          <AnimatePresence initial={false}>
            {choices.length > 0 && (
              <motion.div key="choices" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={T.base} className="overflow-hidden border-t border-rule">
                <div className="px-4 py-3">
                  <p className="mb-2 text-[13px] text-ink-2"><span className="font-medium text-ink">{choices.length} files found.</span> Choose one. Apps, executables and scripts are listed first.</p>
                  <ul className="scroll-thin max-h-60 divide-y divide-rule overflow-y-auto border-y border-rule">
                    {choices.map((f) => (
                      <li key={(f.webkitRelativePath || f.relPath || f.name) + f.size}>
                        <button type="button" onClick={() => pick(f)} className="grid w-full grid-cols-[minmax(0,1fr)_auto] gap-3 px-1 py-2 text-left hover:bg-paper">
                          <span className="wrap-any font-mono text-[12px] text-ink">{f.webkitRelativePath || f.relPath || f.name}</span>
                          <span className="num font-mono text-[11px] text-ink-3">{formatBytes(f.size)}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              </motion.div>
            )}
            {file && (
              <motion.div key="file" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={T.base} className="overflow-hidden border-t border-rule">
                <div className="flex items-center gap-3 px-4 py-3.5">
                  <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-rule-2 bg-paper font-mono text-[10px] uppercase text-ink-2">
                    {(file.name.includes('.') ? file.name.split('.').pop() : 'bin').slice(0, 4)}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="wrap-any text-[14px] font-medium text-ink">{file.name}</p>
                    <p className="num font-mono text-[11px] text-ink-3">{formatBytes(file.size)} · modified {new Date(file.lastModified).toLocaleDateString()}</p>
                  </div>
                  <Button size="sm" variant="ghost" onClick={() => input.current?.click()}>Replace</Button>
                  <button type="button" onClick={() => { setFile(null); setPassword('') }} aria-label="Remove file" className="rounded-md p-1.5 text-ink-3 hover:bg-paper-2 hover:text-ink">
                    <X className="h-4 w-4" />
                  </button>
                </div>
                {ARCHIVE.test(file.name) && (
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-rule px-4 py-2.5">
                    <KeyRound className="h-3.5 w-3.5 shrink-0 text-ink-3" />
                    <label htmlFor="zip-pw" className="shrink-0 text-[12.5px] text-ink-2">Archive password <span className="text-ink-3">(optional)</span></label>
                    <input id="zip-pw" type="text" autoComplete="off" spellCheck={false} value={password} onChange={(e) => setPassword(e.target.value)}
                           placeholder="“infected” is tried automatically"
                           className="h-8 min-w-[180px] flex-1 rounded-md border border-rule-2 bg-paper px-2.5 font-mono text-[12px] text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-accent focus:outline-none" />
                  </div>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          {/* Google Play check: both states explained, the current one emphasised */}
          <div className="border-t border-rule px-4 py-4">
            <div className="flex items-center justify-between gap-4">
              <label htmlFor="google-toggle" className="text-[14px] font-medium text-ink">Google Play cross-verification</label>
              <div className="flex items-center gap-2.5">
                <span className="w-6 text-right font-mono text-[11px] text-ink-2">{google ? 'On' : 'Off'}</span>
                <Switch id="google-toggle" checked={google} onChange={setGoogle} label="Google Play cross-verification" />
              </div>
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {[
                [false, 'Off', 'No Google services are contacted. You get the standard security report.'],
                [true, 'On', 'For Android apps, the package and app name are looked up on Google Play and compared with the APK. The file itself is never uploaded.'],
              ].map(([state, t, d]) => (
                <button key={t} type="button" onClick={() => setGoogle(state)} aria-pressed={google === state}
                        className={`rounded-md border px-3 py-2.5 text-left transition-colors duration-150 ${google === state ? 'border-ink bg-paper' : 'border-rule hover:border-rule-2'}`}>
                  <span className={`font-mono text-[10.5px] uppercase tracking-wider ${google === state ? 'text-ink' : 'text-ink-3'}`}>{t}</span>
                  <span className={`mt-1 block text-[12.5px] leading-relaxed ${google === state ? 'text-ink-2' : 'text-ink-3'}`}>{d}</span>
                </button>
              ))}
            </div>
            {!googleApplies && google && <p className="mt-2 text-[12px] text-ink-3">This file is not an Android app, so the Google Play check will be skipped.</p>}
          </div>

          <AnimatePresence>
            {err && (
              <motion.div role="alert" key="err" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} transition={T.fast}
                          className="overflow-hidden border-t border-crit/30 bg-crit-soft">
                <p className="px-4 py-3 text-[13px] leading-relaxed text-crit">{err}</p>
              </motion.div>
            )}
          </AnimatePresence>

          <div className="flex flex-col-reverse items-stretch gap-3 border-t border-rule px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-[12px] text-ink-3">{file ? 'Ready. Results usually appear within a minute.' : 'Select a file to begin.'}</p>
            <Button variant="primary" size="lg" disabled={!file || busy} onClick={() => onSubmit(file, google, password)}>
              {busy ? <><Spinner /> Uploading…</> : <>Start analysis <ArrowRight className="h-4 w-4" /></>}
            </Button>
          </div>
        </div>
      </section>

      {/* method + environment */}
      <div className="max-w-[520px] space-y-10">
        <ol className="border-t border-ink">
          {[
            ['Static analysis', 'Permissions, code, certificates, structure and network indicators, read without running the file.'],
            ['Existing evidence', 'Antivirus reputation and sandbox reports looked up by hash. The file is never uploaded to them.'],
            ['Transparent scoring', 'Each point of the score traces to a finding with an evidence ID.'],
            ['Plain-language report', 'A briefing for anyone, with a technical view for analysts.'],
          ].map(([t, d], i) => (
            <li key={t} className="grid grid-cols-[32px_minmax(0,1fr)] border-b border-rule py-3">
              <span className="num pt-[3px] font-mono text-[11px] text-ink-3">{String(i + 1).padStart(2, '0')}</span>
              <span><span className="text-[14px] font-medium text-ink">{t}</span><span className="block text-[13px] leading-relaxed text-ink-2">{d}</span></span>
            </li>
          ))}
        </ol>
        {health && (
          <div>
            <p className="kicker mb-2">This environment</p>
            {health.status === 'down' ? (
              <p className="flex items-center gap-2 text-[13px] text-crit"><Dot tone="bad" /> Backend unreachable. Start the API server and reload.</p>
            ) : deps && (
              <dl className="text-[13px]">
                <Env label="Static engine" tone="good" value={deps.static_engine.mobsf_configured ? (deps.static_engine.mobsf_reachable ? 'MobSF + Androguard' : 'Androguard (MobSF unreachable)') : 'Androguard'} />
                <Env label="Runtime evidence" tone={deps.dynamic.configured ? 'good' : 'warn'} value={deps.dynamic.configured ? deps.dynamic.providers.join(' → ') : 'Not configured'} />
                <Env label="AI explanation" tone={deps.llm.configured ? 'good' : 'warn'} value={deps.llm.configured ? deps.llm.model : 'Not configured · rule-based report'} />
              </dl>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

function Dot({ tone }) {
  const c = { good: 'bg-good', warn: 'border border-med bg-med-soft', bad: 'bg-crit' }[tone]
  return <span aria-hidden className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${c}`} />
}
function Env({ label, value, tone }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-rule py-2 last:border-b-0">
      <dt className="shrink-0 text-ink-3">{label}</dt>
      <dd className="flex min-w-0 items-center gap-2 text-right text-ink">
        <span className="wrap-any font-mono text-[11.5px]">{value}</span><Dot tone={tone} />
        <span className="sr-only">{tone === 'good' ? 'available' : 'limited'}</span>
      </dd>
    </div>
  )
}

const RANK = [
  [/\.(apk|xapk|apks|apkm|exe|dll|scr|elf|so|bin|sys|msi|jar|dex|macho|out)$/i, 5],
  [/\.(ps1|psm1|sh|bash|bat|cmd|js|jse|vbs|vbe|hta|wsf|py|pl|php|lnk)$/i, 4],
  [/\.(docm|xlsm|pptm|doc|xls|ppt|rtf|pdf|docx|xlsx|pptx|one)$/i, 3],
  [/\.(zip|rar|7z|gz|tar|iso|img)$/i, 2],
  [/^[^.]+$/, 4],  // no extension: often a Linux/IoT binary
]
const rank = (name) => (RANK.find(([re]) => re.test(name)) || [null, 1])[1]
const isJunk = (name) => /(^|\/)(\.ds_store|thumbs\.db|desktop\.ini)$/i.test(name) || /(^|\/)__macosx\//i.test(name)

// Recursively read a dropped folder (File and Directory Entries API).
function walkEntry(entry, path = '') {
  return new Promise((resolve) => {
    if (entry.isFile) {
      entry.file((f) => { f.relPath = path + f.name; resolve([f]) }, () => resolve([]))
    } else if (entry.isDirectory) {
      const reader = entry.createReader()
      const all = []
      const readBatch = () => reader.readEntries(async (batch) => {
        if (!batch.length) return resolve((await Promise.all(all.map((e) => walkEntry(e, path + entry.name + '/')))).flat())
        all.push(...batch)
        readBatch()
      }, () => resolve([]))
      readBatch()
    } else resolve([])
  })
}
