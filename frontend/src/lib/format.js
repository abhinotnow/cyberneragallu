// Pure presentation helpers. No data is invented here.

export const formatBytes = (n) => {
  if (!n && n !== 0) return '—'
  if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(n >= 10240 ? 0 : 1)} KB`
  return `${n} B`
}

export const stageDuration = (stage, now = Date.now()) => {
  if (!stage?.started_at) return ''
  const end = stage.finished_at ? new Date(stage.finished_at) : new Date(now)
  const ms = Math.max(0, end - new Date(stage.started_at))
  if (ms < 1000) return '<1s'
  if (ms < 60000) return `${Math.round(ms / 1000)}s`
  return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`
}

export const formatDate = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  return d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
export const bySeverity = (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)

// Risk category -> tone token + one-word statement used by the verdict typography.
export const RISK = {
  'High Risk': { tone: 'crit', word: 'High risk', soft: 'bg-crit-soft', text: 'text-crit', bar: 'bg-crit' },
  Suspicious: { tone: 'high', word: 'Suspicious', soft: 'bg-high-soft', text: 'text-high', bar: 'bg-high' },
  'Low Risk Observed': { tone: 'good', word: 'Low risk observed', soft: 'bg-good-soft', text: 'text-good', bar: 'bg-good' },
  Inconclusive: { tone: 'low', word: 'Inconclusive', soft: 'bg-low-soft', text: 'text-low', bar: 'bg-low' },
}

export const TYPE_LABEL = {
  permission: 'Permissions', permission_combination: 'Permission combinations', component: 'Components',
  configuration: 'Configuration', certificate: 'Certificate', code: 'Code indicators', network: 'Network indicators',
  scanner: 'MobSF scanner', dynamic: 'Runtime & reputation', identity: 'Identity (Google Play)', behaviour: 'Behaviour indicators',
}
export const TYPE_LABEL_FILE = { code: 'Packing & obfuscation', configuration: 'Structure & disguise' }

export const CATEGORY_LABEL = {
  permissions: 'Permissions', permission_combinations: 'Permission combinations', code_indicators: 'Code indicators',
  configuration: 'Configuration', network: 'Network', scanner: 'Scanner (MobSF)', dynamic: 'Runtime & reputation',
  identity: 'Identity (Google Play)', behaviour: 'Behaviour indicators', behaviour_combinations: 'Behaviour combinations',
}
// Category caps mirror backend/app/risk.py CATEGORY_CAPS (display only).
export const CAPS_APK = { permissions: 30, permission_combinations: 20, code_indicators: 25, configuration: 15, network: 15, scanner: 12, dynamic: 35, identity: 15 }
export const CAPS_FILE = { behaviour: 45, behaviour_combinations: 25, code_indicators: 25, configuration: 15, network: 15, dynamic: 35 }

export const ARTIFACT_SHORT = {
  android_apk: 'APK', elf: 'ELF', pe: 'EXE', macho: 'Mach-O', dex: 'DEX', script: 'Script', pdf: 'PDF', office: 'Office',
  java_archive: 'JAR', java_class: 'Class', archive: 'Archive', text: 'Text', binary: 'Binary',
}

export const isFileArtifact = (job) => (job?.static_analysis?.artifact || job?.app?.artifact || 'android_apk') !== 'android_apk'

export const allFindings = (job) => [
  ...(job?.static_analysis?.findings || []),
  ...(job?.dynamic_analysis?.findings || []),
  ...(job?.google_verification_enabled ? job?.google_play?.findings || [] : []),
]

export const GOOGLE_OUTCOME = {
  exact_package_listing_found: { label: 'Exact package listing found', tone: 'good' },
  possible_identity_mismatch: { label: 'Possible identity mismatch', tone: 'high' },
  possible_brand_impersonation: { label: 'Possible brand impersonation', tone: 'crit' },
  no_matching_listing: { label: 'No matching listing', tone: 'low' },
  inconclusive: { label: 'Inconclusive', tone: 'low' },
  verification_unavailable: { label: 'Verification unavailable', tone: 'low' },
  skipped: { label: 'Not performed', tone: 'low' },
}
