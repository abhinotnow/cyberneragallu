import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, MotionConfig, motion } from 'motion/react'
import { Plus } from 'lucide-react'
import { analyzeApk, getAnalysis, reanalyze } from './api'
import { Button, T } from './components/kit'
import ProgressScreen from './components/ProgressScreen'
import ReportScreen from './components/ReportScreen'
import UploadScreen from './components/UploadScreen'

const STEPS = [['upload', 'Intake'], ['progress', 'Analysis'], ['report', 'Report']]

function Shell({ screen, onNew, children }) {
  const idx = STEPS.findIndex(([k]) => k === screen)
  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 h-[52px] border-b border-rule bg-paper">
        <div className="mx-auto flex h-full w-full max-w-[1240px] items-center justify-between gap-4 px-5 sm:px-8">
          <button type="button" onClick={onNew} className="flex items-center gap-2.5" aria-label="Cyberneragallu, start a new analysis">
            <span aria-hidden className="grid h-5 w-5 grid-cols-2 gap-[2px]">
              <span className="bg-ink" /><span className="bg-ink" /><span className="bg-ink" /><span className="bg-accent" />
            </span>
            <span className="font-mono text-[12px] font-medium tracking-[0.12em] text-ink">CYBERNERAGALLU</span>
            <span className="hidden text-[13px] text-ink-3 md:inline">/ File security analysis</span>
          </button>
          <nav aria-label="Progress" className="hidden items-center gap-2 font-mono text-[11px] sm:flex">
            {STEPS.map(([k, label], i) => (
              <span key={k} className="flex items-center gap-2">
                {i > 0 && <span className="h-px w-5 bg-rule-2" />}
                <span aria-current={i === idx ? 'step' : undefined} className={i === idx ? 'text-ink' : i < idx ? 'text-ink-2' : 'text-ink-3'}>
                  {String(i + 1).padStart(2, '0')} {label}
                </span>
              </span>
            ))}
          </nav>
          {screen !== 'upload'
            ? <Button size="sm" variant="secondary" onClick={onNew}><Plus className="h-3.5 w-3.5" /> New analysis</Button>
            : <span className="w-[1px]" />}
        </div>
      </header>
      <div className="flex-1">{children}</div>
    </div>
  )
}

// Screens: upload -> progress (real backend stages, polled) -> report
export default function App() {
  const [screen, setScreen] = useState('upload')
  const [job, setJob] = useState(null)
  const [fileName, setFileName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const timer = useRef(null)

  const stopPolling = () => { if (timer.current) clearTimeout(timer.current); timer.current = null }
  useEffect(() => stopPolling, [])

  const poll = useCallback((id) => {
    stopPolling()
    const tick = async () => {
      try {
        const data = await getAnalysis(id)
        setError('')
        setJob(data)
        if (data.status === 'failed') return
        if (data.status === 'completed') {
          setScreen('report')  // the rule-based report is shown at once
          if (data.ai_status !== 'pending') return
          timer.current = setTimeout(tick, 2000)  // keep polling quietly until the AI explanation replaces it
          return
        }
      } catch (e) {
        setError(`Lost contact with the backend: ${e.message}`)
      }
      timer.current = setTimeout(tick, 700)
    }
    tick()
  }, [])

  const start = async (file, google, password = '') => {
    setBusy(true); setError(''); setJob(null); setFileName(file.name)
    try {
      const accepted = await analyzeApk(file, google, password)
      setScreen('progress')
      poll(accepted.analysis_id)
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const toggleAndReanalyse = async (google) => {
    if (!job) return
    setBusy(true); setError('')
    try {
      const accepted = await reanalyze(job.analysis_id, google)
      setJob(null)
      setScreen('progress')
      poll(accepted.analysis_id)
    } catch (e) {
      // Cache expired: fall back to a fresh upload.
      setError(e.message)
      setScreen('upload')
    } finally {
      setBusy(false)
    }
  }

  const reset = () => { stopPolling(); setJob(null); setError(''); setScreen('upload') }

  useEffect(() => { window.scrollTo({ top: 0 }) }, [screen])

  return (
    <MotionConfig reducedMotion="user">
      <Shell screen={screen} onNew={reset}>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div key={screen} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={T.fast}>
            {screen === 'upload' && <UploadScreen onSubmit={start} busy={busy} error={error} />}
            {screen === 'progress' && <ProgressScreen job={job} fileName={fileName} onBack={reset} error={error} />}
            {screen === 'report' && job && <ReportScreen job={job} onToggleReanalyse={toggleAndReanalyse} busy={busy} />}
          </motion.div>
        </AnimatePresence>
      </Shell>
    </MotionConfig>
  )
}
