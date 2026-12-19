// Thin client for the FastAPI backend. Same-origin /api (Vite proxy in dev).
async function handle(res) {
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail ?? body)
    } catch { /* not JSON */ }
    throw new Error(detail)
  }
  return res.json()
}

export async function analyzeApk(file, googleVerification, archivePassword = '') {
  const form = new FormData()
  form.append('file', file, file.name)
  form.append('google_verification', googleVerification ? 'true' : 'false')
  if (archivePassword) form.append('archive_password', archivePassword)
  return handle(await fetch('/api/analyze', { method: 'POST', body: form }))
}

export async function reanalyze(analysisId, googleVerification) {
  return handle(await fetch('/api/reanalyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ analysis_id: analysisId, google_verification: googleVerification }),
  }))
}

export async function getAnalysis(analysisId) {
  return handle(await fetch(`/api/analyze/${analysisId}`))
}

export async function getHealth() {
  return handle(await fetch('/api/health'))
}

export const reportDownloadUrl = (id) => `/api/report/${id}?download=true`
export const reportPdfUrl = (id) => `/api/report/${id}/pdf`
