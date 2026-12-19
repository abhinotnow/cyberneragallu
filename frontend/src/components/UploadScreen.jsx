import { useEffect, useRef, useState } from 'react'
import { FileArchive, FolderOpen, Globe2, KeyRound, Loader2, ShieldCheck, UploadCloud, X } from 'lucide-react'
import { getHealth } from '../api'
import { Toggle, formatBytes } from './ui'

export default function UploadScreen({ onSubmit, busy, error }) {
  const [file, setFile] = useState(null)
  const [google, setGoogle] = useState(true)
  const [drag, setDrag] = useState(false)
  const [localError, setLocalError] = useState('')
  const [health, setHealth] = useState(null)
  const input = useRef(null)
  const folderInput = useRef(null)
  const [password, setPassword] = useState('')
  const [choices, setChoices] = useState([])  // several analysable files found in a folder / multi-drop

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth({ status: 'down' }))
  }, [])

  const pick = (f) => {
    if (!f) return
    if (f.size === 0) {
      setLocalError(`"${f.name}" is empty, so there is nothing to analyse.`)
      setFile(null)
      return
    }
    setLocalError('')
    setChoices([])
    setFile(f)
  }

  const pickMany = (files) => {
    const ok = files.filter((f) => f.size > 0 && !isJunk(f.name))
    if (ok.length === 0) {
      setFile(null)
      setChoices([])
      setLocalError(files.length ? 'No non-empty files were found in that selection.' : '')
      return
    }
    if (ok.length === 1) return pick(ok[0])
    setLocalError('')
    setFile(null)
    // riskiest-looking file types first (apps, executables, scripts, macro documents), then by size
    setChoices(ok.sort((a, b) => rank(b.name) - rank(a.name) || b.size - a.size))
  }

  const onDrop = async (e) => {
    e.preventDefault()
    setDrag(false)
    const items = [...(e.dataTransfer.items || [])].map((i) => i.webkitGetAsEntry?.()).filter(Boolean)
    if (items.some((it) => it.isDirectory)) {
      pickMany((await Promise.all(items.map(walkEntry))).flat())
    } else {
      pickMany([...(e.dataTransfer.files || [])])
    }
  }

  const deps = health?.dependencies
  return (
    <div className="mx-auto max-w-2xl px-4 pb-16 pt-12">
      <header className="mb-10 text-center">
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-cyan-400/30 bg-cyan-400/5 px-3 py-1 text-[11px] font-bold tracking-[0.25em] text-cyan-300">
          <ShieldCheck className="h-3.5 w-3.5" /> CUDA CARTEL
        </div>
        <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">AI-Assisted File Security Analyzer</h1>
        <p className="mx-auto mt-3 max-w-lg text-sm text-slate-400">
          Upload an Android app or any suspicious file (Windows or Linux programs, scripts, PDFs, Office documents, archives) and get a plain-language security report backed by evidence.
        </p>
      </header>

      <div
        role="button"
        tabIndex={0}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current?.click()}
        onDragOver={(e) => { e.preventDefault(); setDrag(true) }}
        onDragLeave={() => setDrag(false)}
        onDrop={onDrop}
        className={`card flex cursor-pointer flex-col items-center justify-center border-2 border-dashed px-6 py-12 text-center transition-colors ${drag ? 'border-cyan-400 bg-cyan-400/5' : 'border-slate-700 hover:border-slate-500'}`}
      >
        <UploadCloud className="mb-3 h-10 w-10 text-cyan-300" />
        <p className="text-sm font-medium text-slate-200">Drag and drop any file, a ZIP or a folder here</p>
        <p className="mt-1 text-xs text-slate-500">APK / XAPK · EXE / DLL · ELF · scripts · PDF · Office · JAR · ZIP (password-protected too) · folders · max {health?.limits?.max_upload_mb ?? 150} MB · files are analysed, never executed</p>
        <input ref={input} type="file" multiple className="hidden" onChange={(e) => { pickMany([...(e.target.files || [])]); e.target.value = '' }} />
        <input ref={folderInput} type="file" webkitdirectory="" directory="" multiple className="hidden" onChange={(e) => { pickMany([...(e.target.files || [])]); e.target.value = '' }} />
      </div>
      <div className="mt-2 flex justify-center">
        <button type="button" onClick={() => folderInput.current?.click()} className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-cyan-300 hover:bg-slate-800">
          <FolderOpen className="h-3.5 w-3.5" /> Choose a folder instead
        </button>
      </div>

      {choices.length > 0 && (
        <div className="card mt-3 px-4 py-3">
          <p className="mb-2 text-sm text-slate-200">{choices.length} files found. Choose one to analyse (apps, executables and scripts are listed first):</p>
          <ul className="max-h-56 space-y-1 overflow-auto">
            {choices.map((f) => (
              <li key={(f.webkitRelativePath || f.name) + f.size}>
                <button type="button" onClick={() => pick(f)} className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm hover:bg-slate-800">
                  <FileArchive className="h-4 w-4 shrink-0 text-cyan-300" />
                  <span className="break-anywhere flex-1 text-slate-200">{f.webkitRelativePath || f.relPath || f.name}</span>
                  <span className="text-xs text-slate-500">{formatBytes(f.size)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      {file && (
        <div className="card mt-3 flex items-center gap-3 px-4 py-3">
          <FileArchive className="h-8 w-8 shrink-0 text-cyan-300" />
          <div className="min-w-0 flex-1">
            <p className="break-anywhere text-sm font-medium text-slate-100">{file.name}</p>
            <p className="text-xs text-slate-500">{formatBytes(file.size)} · modified {new Date(file.lastModified).toLocaleDateString()}</p>
          </div>
          <button type="button" onClick={() => setFile(null)} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200" aria-label="Remove file">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}
      {file && /\.(zip|xapk|apks|apkm)$/i.test(file.name) && (
        <div className="card mt-2 flex items-center gap-3 px-4 py-2.5">
          <KeyRound className="h-4 w-4 shrink-0 text-slate-400" />
          <label htmlFor="zip-pw" className="shrink-0 text-xs text-slate-400">Archive password (optional)</label>
          <input id="zip-pw" type="text" autoComplete="off" spellCheck={false} value={password} onChange={(e) => setPassword(e.target.value)}
                 placeholder="MalwareBazaar's 'infected' is tried automatically"
                 className="min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-950/60 px-2 py-1 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none" />
        </div>
      )}

      <div className="card mt-4 px-5 py-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <label htmlFor="google-toggle" className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Globe2 className="h-4 w-4 text-cyan-300" /> Google Play Cross-Verification
              <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${google ? 'bg-cyan-400/15 text-cyan-300' : 'bg-slate-700 text-slate-300'}`}>{google ? 'ON' : 'OFF'}</span>
            </label>
            <p className="mt-1.5 text-sm text-slate-400">For Android apps: compare the APK with available Google Play Store information to identify possible app-identity inconsistencies.</p>
            <p className="mt-2 text-xs text-slate-500">
              {google
                ? 'Only the package name and app name are looked up on Google Play. The file itself is never uploaded. Ignored for files that are not Android apps.'
                : 'No Google services will be contacted. You will get the standard security analysis report.'}
            </p>
          </div>
          <Toggle id="google-toggle" checked={google} onChange={setGoogle} label="Google Play Cross-Verification" />
        </div>
      </div>

      {(localError || error) && (
        <div role="alert" className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">{localError || error}</div>
      )}

      <button
        type="button"
        disabled={!file || busy}
        onClick={() => onSubmit(file, google, password)}
        className="mt-5 flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400"
      >
        {busy ? <Loader2 className="spin h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
        {busy ? 'Uploading…' : 'Analyse'}
      </button>

      <div className="mt-8 flex flex-wrap justify-center gap-2 text-[11px]">
        {health?.status === 'down' && <Chip tone="bad">Backend unreachable</Chip>}
        {deps && (
          <>
            <Chip tone="good">Static: {deps.static_engine.mobsf_configured ? (deps.static_engine.mobsf_reachable ? 'MobSF + Androguard' : 'Androguard (MobSF unreachable)') : 'Androguard'}</Chip>
            <Chip tone={deps.llm.configured ? 'good' : 'warn'}>AI explanation: {deps.llm.configured ? deps.llm.model : 'not configured (rule-based report)'}</Chip>
            <Chip tone={deps.dynamic.configured ? 'good' : 'warn'}>Dynamic: {deps.dynamic.configured ? deps.dynamic.providers.join(' → ') : 'not configured'}</Chip>
          </>
        )}
      </div>
    </div>
  )
}

function Chip({ children, tone }) {
  const t = { good: 'border-emerald-400/30 text-emerald-300', warn: 'border-amber-400/30 text-amber-200', bad: 'border-red-400/40 text-red-300' }[tone]
  return <span className={`rounded-full border bg-slate-900/60 px-2.5 py-1 ${t}`}>{children}</span>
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
