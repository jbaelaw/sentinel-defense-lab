import type { Severity } from '../types'

interface SeverityBadgeProps {
  severity: Severity | string
}

const knownSeverities = new Set<Severity>(['low', 'medium', 'high', 'critical'])

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const normalizedSeverity = knownSeverities.has(severity as Severity) ? severity : 'medium'
  return (
    <span className={`severity-badge severity-badge--${normalizedSeverity}`}>
      {severity}
    </span>
  )
}
