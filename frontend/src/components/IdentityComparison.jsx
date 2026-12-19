import { CheckCircle2, ExternalLink, Globe2, HelpCircle, Smartphone, XCircle } from 'lucide-react'
import { AppIcon, EvidenceChip, Section } from './ui'

const OUTCOMES = {
  exact_package_listing_found: { label: 'Exact Package Listing Found', tone: 'text-emerald-300 border-emerald-400/40 bg-emerald-400/10' },
  possible_identity_mismatch: { label: 'Possible Identity Mismatch', tone: 'text-amber-200 border-amber-400/40 bg-amber-400/10' },
  possible_brand_impersonation: { label: 'Possible Brand Impersonation', tone: 'text-red-300 border-red-500/40 bg-red-500/10' },
  no_matching_listing: { label: 'No Matching Listing', tone: 'text-slate-200 border-slate-500/40 bg-slate-500/10' },
  inconclusive: { label: 'Inconclusive', tone: 'text-slate-200 border-slate-500/40 bg-slate-500/10' },
  verification_unavailable: { label: 'Verification Unavailable', tone: 'text-slate-300 border-slate-500/40 bg-slate-500/10' },
}

const ICON_LABEL = {
  very_similar: 'Very similar (AI visual comparison)',
  somewhat_similar: 'Somewhat similar (AI visual comparison)',
  different: 'Visibly different (AI visual comparison)',
  not_assessed: 'Not assessed by AI (shown side by side for you to compare)',
}

function Row({ label, value, ok }) {
  return (
    <div className="grid grid-cols-[150px_1fr] gap-3 py-2 text-sm">
      <span className="text-slate-400">{label}</span>
      <span className="break-anywhere flex items-start gap-1.5 text-slate-100">
        {ok === true && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />}
        {ok === false && <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />}
        {ok === null && <HelpCircle className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />}
        <span>{value}</span>
      </span>
    </div>
  )
}

export default function IdentityComparison({ job, onEvidence }) {
  const gp = job.google_play
  const cmp = gp.comparison
  const cand = gp.candidate
  const outcome = OUTCOMES[gp.status] || OUTCOMES.inconclusive
  return (
    <Section title="Google Play Cross-Verification" icon={Globe2}
             right={<span className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${outcome.tone}`}>{outcome.label}</span>}>
      <p className="text-sm text-slate-300">{gp.message}</p>

      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <div className="rounded-xl border border-slate-700 bg-slate-900/50 p-4">
          <p className="label mb-3 flex items-center gap-1.5"><Smartphone className="h-3.5 w-3.5" /> Uploaded APK</p>
          <div className="flex items-center gap-3">
            <AppIcon src={job.app.icon_url} alt="Uploaded APK icon" size={64} />
            <div className="min-w-0">
              <p className="break-anywhere font-semibold text-white">{job.app.name || '(name not resolved)'}</p>
              <p className="break-anywhere font-mono text-xs text-slate-400">{job.app.package_name}</p>
            </div>
          </div>
          <p className="break-anywhere mt-3 text-xs text-slate-400"><span className="text-slate-500">Signer: </span>{job.static_analysis?.certificate?.subject || 'unsigned'}</p>
        </div>
        <div className="rounded-xl border border-slate-700 bg-slate-900/50 p-4">
          <p className="label mb-3 flex items-center gap-1.5"><Globe2 className="h-3.5 w-3.5" /> Google Play {gp.lookup_method === 'app_name_search' ? 'candidate (unverified)' : 'listing'}</p>
          {cand ? (
            <>
              <div className="flex items-center gap-3">
                <AppIcon src={cand.icon} alt="Google Play listing icon" size={64} />
                <div className="min-w-0">
                  <p className="break-anywhere font-semibold text-white">{cand.title}</p>
                  <p className="break-anywhere font-mono text-xs text-slate-400">{cand.app_id}</p>
                </div>
              </div>
              <p className="mt-3 text-xs text-slate-400">
                <span className="text-slate-500">Developer: </span>{cand.developer || 'unknown'}
                {cand.genre && <> · <span className="text-slate-500">Category: </span>{cand.genre}</>}
                {cand.installs && <> · {cand.installs} installs</>}
              </p>
              {cand.url && (
                <a href={cand.url} target="_blank" rel="noreferrer noopener" className="mt-2 inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline">
                  View listing <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </>
          ) : (
            <p className="text-sm text-slate-400">No listing data available.</p>
          )}
        </div>
      </div>

      {cmp && (
        <div className="mt-4 divide-y divide-slate-800 rounded-xl border border-slate-800 px-4">
          <Row label="Package ID" ok={cmp.package_match === null ? null : cmp.package_match}
               value={cmp.package_match ? 'Exact package ID exists on Google Play' : cmp.listing_package ? `Different: ${cmp.uploaded_package} vs ${cmp.listing_package}` : `${cmp.uploaded_package} not found on Google Play`} />
          {cmp.name_similarity !== null && cmp.name_similarity !== undefined && (
            <Row label="App name" ok={cmp.name_similarity >= 0.6} value={`${Math.round(cmp.name_similarity * 100)}% similar. ${cmp.name_verdict}`} />
          )}
          {cmp.listing_developer && <Row label="Listed developer" value={cmp.listing_developer} />}
          <Row label="Signing certificate" ok={null} value={cmp.signing_certificate} />
          <Row label="Icon" ok={null} value={cmp.icons_available ? (ICON_LABEL[cmp.icon_assessment] || ICON_LABEL.not_assessed) + (cmp.icon_observations ? `. ${cmp.icon_observations}` : '') : 'Both icons not available for comparison'} />
        </div>
      )}

      {gp.findings?.length > 0 && (
        <div className="mt-4 space-y-2">
          {gp.findings.map((f) => (
            <div key={f.evidence_id} className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-sm">
              <div className="flex items-center gap-2"><EvidenceChip id={f.evidence_id} onClick={onEvidence} /><span className="font-medium text-slate-100">{f.title}</span></div>
              <p className="mt-1 text-slate-400">{f.description}</p>
            </div>
          ))}
        </div>
      )}

      {gp.other_candidates?.length > 0 && (
        <p className="mt-3 text-xs text-slate-500">Other unverified search results: {gp.other_candidates.map((c) => `${c.title} (${c.app_id})`).join(', ')}</p>
      )}
      <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-slate-500">
        {gp.limitations?.map((l) => <li key={l}>{l}</li>)}
      </ul>
    </Section>
  )
}
