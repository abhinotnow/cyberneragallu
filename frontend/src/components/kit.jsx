import { useId, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { ChevronDown, FileCode2 } from 'lucide-react'
import { ARTIFACT_SHORT } from '../lib/format'

export const EASE = [0.25, 1, 0.5, 1]
export const T = { fast: { duration: 0.16, ease: EASE }, base: { duration: 0.24, ease: EASE }, slow: { duration: 0.34, ease: EASE } }

/* ── severity: shape + colour + text (never colour alone) ─────────────────── */
const SEV = {
  critical: { c: 'bg-crit border-crit', label: 'Critical', shape: 'filled' },
  high: { c: 'bg-high border-high', label: 'High', shape: 'filled' },
  medium: { c: 'border-med', label: 'Medium', shape: 'half' },
  low: { c: 'border-low', label: 'Low', shape: 'outline' },
  info: { c: 'border-ink-3', label: 'Info', shape: 'dot' },
}
const SEV_TEXT = { critical: 'text-crit', high: 'text-high', medium: 'text-med', low: 'text-low', info: 'text-ink-3' }

export function SevMark({ level, className = '' }) {
  const s = SEV[level] || SEV.info
  if (s.shape === 'dot') return <span aria-hidden className={`inline-block h-1.5 w-1.5 rounded-full bg-ink-3 ${className}`} />
  if (s.shape === 'half') {
    return <span aria-hidden className={`relative inline-block h-2 w-2 shrink-0 overflow-hidden border ${s.c} ${className}`}><span className="absolute inset-x-0 bottom-0 h-1/2 bg-med" /></span>
  }
  return <span aria-hidden className={`inline-block h-2 w-2 shrink-0 border ${s.c} ${level === 'critical' ? 'rotate-45' : ''} ${className}`} />
}

export function Sev({ level, className = '' }) {
  const s = SEV[level] || SEV.info
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-[0.06em] ${SEV_TEXT[level] || 'text-ink-3'} ${className}`}>
      <SevMark level={level} />{s.label}
    </span>
  )
}

export const TONE = {
  crit: 'text-crit bg-crit-soft', high: 'text-high bg-high-soft', med: 'text-med bg-med-soft',
  low: 'text-low bg-low-soft', good: 'text-good bg-good-soft', accent: 'text-accent-ink bg-accent-soft', ink: 'text-ink-2 bg-paper-2',
}
export function Tag({ tone = 'ink', children, className = '' }) {
  return <span className={`inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-[11.5px] font-medium leading-5 ${TONE[tone]} ${className}`}>{children}</span>
}

/* ── evidence id: always mono, clickable when a handler exists ────────────── */
export function EvidenceId({ id, onOpen, className = '' }) {
  if (!onOpen) return <span className={`font-mono text-[11px] text-ink-3 ${className}`}>{id}</span>
  return (
    <button type="button" onClick={(e) => { e.stopPropagation(); onOpen(id) }}
            className={`rounded-sm px-0.5 font-mono text-[11px] text-accent underline decoration-accent/30 underline-offset-[3px] transition-colors duration-150 hover:bg-accent-soft hover:decoration-accent ${className}`}
            aria-label={`Open evidence ${id}`}>
      {id}
    </button>
  )
}

/* ── buttons ──────────────────────────────────────────────────────────────── */
const BTN = {
  primary: 'bg-ink text-sheet hover:bg-ink/85',
  accent: 'bg-accent text-white hover:bg-accent-ink',
  secondary: 'border border-rule-2 bg-sheet text-ink hover:border-ink-3',
  ghost: 'text-ink-2 hover:bg-paper-2 hover:text-ink',
}
export function Button({ as: As = 'button', variant = 'secondary', size = 'md', className = '', children, ...props }) {
  const sz = size === 'lg' ? 'h-11 px-5 text-[14px]' : size === 'sm' ? 'h-8 px-2.5 text-[12.5px]' : 'h-9 px-3.5 text-[13px]'
  return (
    <As className={`inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-md font-medium no-underline transition-[background-color,border-color,color,transform,opacity] duration-150 active:translate-y-px disabled:opacity-40 disabled:active:translate-y-0 ${sz} ${BTN[variant]} ${className}`} {...props}>
      {children}
    </As>
  )
}

/* ── toggle switch ────────────────────────────────────────────────────────── */
export function Switch({ checked, onChange, label, id, disabled }) {
  return (
    <button id={id} type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
            className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors duration-200 ${checked ? 'border-accent bg-accent' : 'border-rule-2 bg-paper-2'}`}>
      <motion.span animate={{ x: checked ? 17 : 1 }} transition={T.base} initial={false}
                   className="h-4 w-4 rounded-full bg-white shadow-[0_1px_2px_rgba(0,0,0,.22)]" />
    </button>
  )
}

/* ── segmented control with a sliding indicator ───────────────────────────── */
export function Segmented({ value, onChange, options, label, size = 'md', full = false }) {
  const group = useId()
  return (
    <div role="tablist" aria-label={label} className={`${full ? 'flex' : 'inline-flex'} rounded-md border border-rule bg-paper-2 p-0.5`}>
      {options.map((o) => {
        const active = value === o.value
        return (
          <button key={o.value} role="tab" aria-selected={active} type="button" onClick={() => onChange(o.value)}
                  className={`relative flex-1 whitespace-nowrap rounded-[5px] font-medium transition-colors duration-150 ${size === 'sm' ? 'px-2.5 py-1 text-[12px]' : 'px-3.5 py-1.5 text-[13px]'} ${active ? 'text-ink' : 'text-ink-3 hover:text-ink-2'}`}>
            {active && <motion.span layoutId={`seg-${group}`} transition={T.base} className="absolute inset-0 rounded-[5px] border border-rule bg-sheet shadow-[0_1px_2px_rgba(24,24,27,.05)]" />}
            <span className="relative">{o.label}</span>
          </button>
        )
      })}
    </div>
  )
}

/* ── accordion row ────────────────────────────────────────────────────────── */
export function Disclosure({ summary, children, open: controlled, onToggle, id, className = '' }) {
  const [inner, setInner] = useState(false)
  const open = controlled ?? inner
  const toggle = () => (onToggle ? onToggle(!open) : setInner(!open))
  const panel = useId()
  return (
    <div id={id} className={className}>
      <button type="button" onClick={toggle} aria-expanded={open} aria-controls={panel}
              className="group flex w-full items-start gap-3 py-3 text-left">
        <div className="min-w-0 flex-1">{summary}</div>
        <ChevronDown className={`mt-0.5 h-4 w-4 shrink-0 text-ink-3 transition-transform duration-200 group-hover:text-ink ${open ? 'rotate-180' : ''}`} />
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div id={panel} key="p" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }}
                      transition={T.base} className="overflow-hidden">
            <div className="pb-4">{children}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

/* ── app / file mark: the real icon when extracted, else a typeset format tile ── */
export function AppMark({ src, artifact, size = 56, alt = '' }) {
  const [broken, setBroken] = useState(false)
  if (src && !broken) {
    return <img src={src} alt={alt} width={size} height={size} onError={() => setBroken(true)}
                style={{ width: size, height: size }} className="shrink-0 rounded-[22%] border border-rule bg-sheet object-contain" />
  }
  return (
    <div style={{ width: size, height: size }} aria-hidden
         className="flex shrink-0 flex-col items-center justify-center rounded-[18%] border border-rule-2 bg-sheet text-ink-2">
      <FileCode2 style={{ width: size * 0.34, height: size * 0.34 }} strokeWidth={1.5} />
      {size >= 44 && <span className="mt-1 font-mono text-[9.5px] uppercase tracking-wider">{ARTIFACT_SHORT[artifact] || 'File'}</span>}
    </div>
  )
}

export function Spinner({ className = 'h-3.5 w-3.5' }) {
  return <span aria-hidden className={`spin inline-block rounded-full border-[1.5px] border-current border-r-transparent ${className}`} />
}

/* ── key/value line ───────────────────────────────────────────────────────── */
export function KV({ k, v, mono = false }) {
  return (
    <div className="grid grid-cols-[minmax(96px,36%)_1fr] gap-4 border-t border-rule py-2 first:border-t-0">
      <dt className="text-[12.5px] text-ink-3">{k}</dt>
      <dd className={`wrap-any text-[13px] text-ink ${mono ? 'font-mono text-[12px]' : ''}`}>{v === null || v === undefined || v === '' ? <span className="text-ink-3">—</span> : String(v)}</dd>
    </div>
  )
}

/* ── numbered report section: omitted by the caller when it has no data ───── */
export function Section({ id, n, title, aside, children, className = '' }) {
  return (
    <section id={id} className={`scroll-mt-32 border-t border-rule pt-7 pb-10 ${className}`} aria-labelledby={`${id}-h`}>
      <header className="mb-5 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 id={`${id}-h`} className="flex items-baseline gap-3 text-[17px] font-semibold tracking-[-0.01em] text-ink">
          {n && <span className="font-mono text-[11px] font-normal text-ink-3 num">{n}</span>}
          {title}
        </h2>
        {aside}
      </header>
      {children}
    </section>
  )
}
