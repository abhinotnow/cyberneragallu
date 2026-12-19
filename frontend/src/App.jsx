import { useCallback, useEffect, useRef, useState } from 'react'
import { analyzeApk, getAnalysis, reanalyze } from './api'
import ProgressScreen from './components/ProgressScreen'
import ReportScreen from './components/ReportScreen'
import UploadScreen from './components/UploadScreen'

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

  return (
    <main className="min-h-screen bg-[radial-gradient(ellipse_at_top,_rgba(34,211,238,0.07),_transparent_55%)]">
      {screen === 'upload' && <UploadScreen onSubmit={start} busy={busy} error={error} />}
      {screen === 'progress' && <ProgressScreen job={job} fileName={fileName} onBack={reset} />}
      {screen === 'report' && job && <ReportScreen job={job} onNew={reset} onToggleReanalyse={toggleAndReanalyse} busy={busy} />}
    </main>
  )
}
