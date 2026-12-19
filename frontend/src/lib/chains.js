// Attack-path mapping, derived ONLY from real findings in the analysis result.
//
// A path exists only when the backend produced a combination finding:
//   - Android: type "permission_combination" (capability "combo:<id>"), evidence = the matched permissions
//   - Other files: type "behaviour" with capability "combo:<id>", evidence = the contributing behaviour rules
// Each path = evidence nodes (what was found) -> one potential outcome (never confirmed by static analysis).
// A node is "observed" only when a runtime finding (sandbox behaviour / network activity) matches it.
// Antivirus reputation and family labels are NOT behaviour, so they never mark a node as observed.

const PERM_CONCEPT = [
  [/READ_SMS|RECEIVE_SMS|SEND_SMS/, 'SMS access', 'sms'],
  [/INTERNET$/, 'Internet access', 'network'],
  [/BIND_ACCESSIBILITY_SERVICE/, 'Accessibility control', 'accessibility'],
  [/SYSTEM_ALERT_WINDOW/, 'Draw over other apps', 'overlay'],
  [/BIND_NOTIFICATION_LISTENER_SERVICE/, 'Notification access', 'notification'],
  [/RECEIVE_BOOT_COMPLETED/, 'Starts at boot', 'boot'],
  [/REQUEST_INSTALL_PACKAGES|INSTALL_PACKAGES/, 'Installs other apps', 'install'],
  [/RECORD_AUDIO/, 'Microphone', 'media'],
  [/CAMERA/, 'Camera', 'media'],
  [/ACCESS_FINE_LOCATION|ACCESS_BACKGROUND_LOCATION|ACCESS_COARSE_LOCATION/, 'Location', 'location'],
  [/READ_CONTACTS|GET_ACCOUNTS/, 'Contacts', 'contacts'],
  [/READ_CALL_LOG/, 'Call log', 'contacts'],
  [/BIND_DEVICE_ADMIN/, 'Device administration', 'admin'],
]

// runtime-observation keywords per concept (matched against sandbox findings, not reputation)
const OBSERVE = {
  sms: /\bsms\b|text message/i,
  network: /network activity|http|dns|connect|contacted|T1071|T1105/i,
  accessibility: /accessib/i,
  overlay: /overlay|draw over|system.alert/i,
  notification: /notification/i,
  boot: /boot|autostart|persist|T1547|T1053/i,
  install: /install|package/i,
  media: /audio|microphone|camera|record/i,
  location: /location|gps/i,
  contacts: /contact|call log|account/i,
  admin: /device admin/i,
  download: /download|http|dns|network activity|ingress|T1105/i,
  persistence: /persist|autostart|run key|cron|schedul|startup|systemd|T1053|T1547|T1543/i,
  evasion: /evasion|disable|defen|obfusc|amsi|T1562|T1027|T1497/i,
  botnet: /flood|ddos|telnet|brute|scan|T1498|T1110|T1046/i,
  credential: /credential|password|browser|cookie|keylog|T1555|T1003|T1056/i,
  injection: /inject|hollow|T1055/i,
  packer: /pack|obfusc|T1027/i,
  ransom: /encrypt|ransom|shadow|T1486|T1490/i,
}

const OUTCOME = {
  overlay_accessibility: 'Fake screens and remote control: potential credential capture',
  sms_intercept_network: 'Potential exposure of SMS codes and messages',
  notification_network: 'Potential exposure of notification contents',
  boot_persistence_sensitive: 'Persistent background access to sensitive data',
  dropper: 'Potential installation of additional apps',
  spyware_surveillance: 'Potential covert surveillance',
  downloader_persistence: 'Potential persistent compromise of the device',
  downloader_evasion: 'Potential undetected payload execution',
  botnet: 'Potential enrolment of the device into a botnet',
  stealer: 'Potential theft of saved credentials',
  ransomware: 'Potential encryption of files for ransom',
  injection_evasion: 'Potential hidden code running inside other processes',
}

const RULE_CONCEPT = [
  [/download|loader|fetch|http request|pipe/i, 'download'],
  [/persist|startup|reboot/i, 'persistence'],
  [/evad|amsi|disable|hid|self|sandbox|debugger|anti/i, 'evasion'],
  [/botnet|flood|denial|iot/i, 'botnet'],
  [/password|cookie|wallet|keyboard|credential/i, 'credential'],
  [/inject|hollow|memory/i, 'injection'],
  [/pack|encrypt|random/i, 'packer'],
  [/ransom|backup|shadow/i, 'ransom'],
  [/network/i, 'network'],
]

const conceptOfRule = (title) => (RULE_CONCEPT.find(([re]) => re.test(title)) || [null, 'other'])[1]

function runtimeFindings(job) {
  const dyn = job?.dynamic_analysis
  if (!dyn || dyn.status !== 'completed') return []
  return (dyn.findings || []).filter((f) => !['dyn:av_reputation', 'dyn:family'].includes(f.capability))
}

function observedBy(concept, runtime) {
  const re = OBSERVE[concept]
  if (!re) return []
  return runtime.filter((f) => re.test(`${f.title} ${f.description} ${(f.technical_evidence || []).join(' ')}`) ||
    (concept === 'network' || concept === 'download') && f.capability === 'dyn:network')
}

function apkNodes(combo, staticFindings) {
  const groups = new Map()
  for (const raw of combo.technical_evidence || []) {
    const perm = raw.split(' ')[0]
    const hit = PERM_CONCEPT.find(([re]) => re.test(perm))
    const [label, concept] = hit ? [hit[1], hit[2]] : [perm.split('.').pop().replace(/_/g, ' ').toLowerCase(), 'other']
    if (!groups.has(label)) groups.set(label, { label, concept, items: [], evidence: [] })
    groups.get(label).items.push(perm)
  }
  for (const node of groups.values()) {
    // static corroboration: the permission findings themselves + code findings for the same capability
    const permEv = staticFindings.filter((f) => f.type === 'permission' && node.items.some((p) => (f.technical_evidence || []).some((e) => e.startsWith(p))))
    const caps = new Set(permEv.map((f) => f.capability).filter(Boolean))
    const codeEv = staticFindings.filter((f) => f.type === 'code' && caps.has(f.capability))
    node.evidence = [...permEv, ...codeEv]
  }
  return [...groups.values()]
}

function fileNodes(combo, staticFindings) {
  return (combo.technical_evidence || []).map((title) => {
    const concept = conceptOfRule(title)
    const evidence = staticFindings.filter((f) =>
      !(f.capability || '').startsWith('combo:') && (f.title === title ||
        (title.startsWith('Packed') && f.capability === 'packer') ||
        (title.startsWith('Network') && f.type === 'network')))
    return { label: title, concept, items: [], evidence }
  })
}

export function deriveAttackPaths(job) {
  const st = job?.static_analysis
  if (!st) return []
  const staticFindings = st.findings || []
  const runtime = runtimeFindings(job)
  const combos = staticFindings.filter((f) =>
    f.type === 'permission_combination' || (f.type === 'behaviour' && (f.capability || '').startsWith('combo:')))
  return combos.map((combo) => {
    const id = (combo.capability || '').replace(/^combo:/, '')
    const nodes = (combo.type === 'permission_combination' ? apkNodes(combo, staticFindings) : fileNodes(combo, staticFindings))
      .map((n) => {
        const runtimeEv = observedBy(n.concept, runtime)
        return { ...n, runtime: runtimeEv, observed: runtimeEv.length > 0 }
      })
    const seen = nodes.filter((n) => n.observed).length
    const status = seen === 0 ? 'potential' : seen === nodes.length ? 'observed' : 'partial'
    return {
      key: combo.evidence_id, combo, id, nodes, status,
      outcome: OUTCOME[id] || 'Potential impact (not confirmed)',
    }
  }).sort((a, b) => ({ observed: 0, partial: 1, potential: 2 }[a.status] - { observed: 0, partial: 1, potential: 2 }[b.status]))
}

export const PATH_STATUS = {
  potential: { label: 'Potential', note: 'Capabilities found in the file; not observed running' },
  partial: { label: 'Partially observed', note: 'Some steps were observed in a sandbox run' },
  observed: { label: 'Observed', note: 'Every step was observed in a sandbox run; the outcome is still not confirmed' },
}
