import { Check, ExternalLink, Minus, X } from 'lucide-react'
import { GOOGLE_OUTCOME } from '../../lib/format'
import { AppMark, EvidenceId, Sev, Tag } from '../kit'

const ICON_LABEL = {
  very_similar: 'Very similar', somewhat_similar: 'Somewhat similar', different: 'Visibly different', not_assessed: 'Not assessed',
}

/* one comparison verdict between the two identity panels */
function Verdict({ state, text }) {
  const glyph = state === 'match' ? <Check className="h-3.5 w-3.5" strokeWidth={2} />
    : state === 'differ' ? <X className="h-3.5 w-3.5" strokeWidth={2} /> : <Minus className="h-3.5 w-3.5" strokeWidth={2} />
  const tone = state === 'match' ? 'text-good border-good/40 bg-good-soft' : state === 'differ' ? 'text-high border-high/40 bg-high-soft' : 'text-ink-3 border-rule-2 bg-sheet'
  return (
    <span className="flex flex-col items-center gap-1 text-center">
      <span className={`inline-flex h-6 w-6 items-center justify-center rounded-full border ${tone}`}>{glyph}</span>
      {text && <span className="max-w-[110px] text-[11px] leading-tight text-ink-3">{text}</span>}
    </span>
  )
}

function Row({ label, left, right, state, verdict, mono }) {
  return (
    <div className="grid grid-cols-1 gap-y-1.5 border-t border-rule py-3 sm:grid-cols-[minmax(0,1fr)_120px_minmax(0,1fr)] sm:items-center sm:gap-x-4">
      <div className="min-w-0">
        <p className="kicker mb-0.5 sm:hidden">{label} · uploaded</p>
        <p className={`wrap-any text-[13.5px] text-ink ${mono ? 'font-mono text-[12px]' : ''}`}>{left || <span className="text-ink-3">—</span>}</p>
      </div>
      <div className="order-last flex items-center gap-2 sm:order-none sm:flex-col sm:gap-0">
        <p className="kicker hidden text-center sm:mb-1.5 sm:block">{label}</p>
        <Verdict state={state} text={verdict} />
      </div>
      <div className="min-w-0 sm:text-right">
        <p className="kicker mb-0.5 sm:hidden">{label} · Google Play</p>
        <p className={`wrap-any text-[13.5px] text-ink ${mono ? 'font-mono text-[12px]' : ''}`}>{right || <span className="text-ink-3">—</span>}</p>
      </div>
    </div>
  )
}

export default function Identity({ job, onOpen }) {
  const gp = job.google_play
  const cmp = gp.comparison
  const cand = gp.candidate
  const outcome = GOOGLE_OUTCOME[gp.status] || GOOGLE_OUTCOME.inconclusive
  const sim = cmp?.name_similarity
  return (
    <div>
      <div className="mb-5 flex flex-col items-start gap-2 sm:flex-row sm:gap-3">
        <Tag tone={outcome.tone}>{outcome.label}</Tag>
        <p className="wrap-any min-w-0 flex-1 text-[13.5px] leading-relaxed text-ink-2">{gp.message}</p>
      </div>

      <div className="rounded-lg border border-rule bg-sheet px-4 sm:px-5">
        {/* panel heads */}
        <div className="grid grid-cols-1 gap-4 py-4 sm:grid-cols-[minmax(0,1fr)_120px_minmax(0,1fr)] sm:items-center">
          <div className="flex min-w-0 items-center gap-3">
            <AppMark src={job.app.icon_url} artifact="android_apk" size={48} alt="Uploaded app icon" />
            <div className="min-w-0">
              <p className="kicker">Uploaded APK</p>
              <p className="wrap-any text-[15px] font-semibold text-ink">{job.app.name || '(name not resolved)'}</p>
            </div>
          </div>
          <p className="hidden text-center font-mono text-[10px] uppercase tracking-wider text-ink-3 sm:block">compared with</p>
          <div className="flex min-w-0 items-center gap-3 sm:flex-row-reverse sm:text-right">
            {cand ? <AppMark src={cand.icon} artifact="android_apk" size={48} alt="Google Play listing icon" /> : <div className="h-12 w-12 shrink-0 rounded-[22%] border border-dashed border-rule-2" />}
            <div className="min-w-0">
              <p className="kicker">Google Play {gp.lookup_method === 'app_name_search' ? 'candidate · unverified' : 'listing'}</p>
              <p className="wrap-any text-[15px] font-semibold text-ink">{cand?.title || 'No listing'}</p>
            </div>
          </div>
        </div>
        {cmp && (
          <>
            <Row label="Package" mono left={cmp.uploaded_package} right={cmp.listing_package || (cmp.package_match === false ? 'not on Google Play' : '')}
                 state={cmp.package_match === true ? 'match' : cmp.package_match === false ? 'differ' : 'unknown'}
                 verdict={cmp.package_match === true ? 'Same ID' : cmp.package_match === false ? 'Different' : 'Unknown'} />
            {sim !== null && sim !== undefined && (
              <Row label="Name" left={cmp.uploaded_name} right={cmp.listing_name} state={sim >= 0.85 ? 'match' : sim >= 0.6 ? 'unknown' : 'differ'}
                   verdict={`${Math.round(sim * 100)}% similar`} />
            )}
            <Row label="Publisher" left={cmp.apk_certificate_subject || 'unsigned'} right={cmp.listing_developer} state="unknown" verdict="Not verifiable" />
            {cmp.icons_available && (
              <Row label="Icon" left="Extracted from APK" right="Listing icon" state={cmp.icon_assessment === 'very_similar' ? 'match' : cmp.icon_assessment === 'different' ? 'differ' : 'unknown'}
                   verdict={ICON_LABEL[cmp.icon_assessment] || ICON_LABEL.not_assessed} />
            )}
          </>
        )}
      </div>

      {(cmp?.signing_certificate || cmp?.icon_observations) && (
        <p className="mt-3 max-w-[80ch] text-[12.5px] leading-relaxed text-ink-3">
          {cmp.signing_certificate} {cmp.icon_observations ? `Icon: ${cmp.icon_observations}` : ''} A matching name, icon or package ID does not prove authenticity.
        </p>
      )}
      {cand?.url && (
        <a href={cand.url} target="_blank" rel="noreferrer noopener" className="mt-3 inline-flex items-center gap-1 text-[12.5px] text-accent hover:underline">
          View the Google Play listing <ExternalLink className="h-3 w-3" />
        </a>
      )}

      {gp.findings?.length > 0 && (
        <ul className="mt-5 divide-y divide-rule border-y border-rule">
          {gp.findings.map((f) => (
            <li key={f.evidence_id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2.5">
              <Sev level={f.severity} />
              <span className="min-w-0 flex-1 text-[13.5px] text-ink">{f.title}</span>
              <EvidenceId id={f.evidence_id} onOpen={onOpen} />
            </li>
          ))}
        </ul>
      )}
      {gp.other_candidates?.length > 0 && (
        <p className="mt-3 text-[12px] text-ink-3">Other unverified search results: {gp.other_candidates.map((c) => `${c.title} (${c.app_id})`).join(', ')}</p>
      )}
    </div>
  )
}
