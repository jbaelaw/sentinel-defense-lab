interface StatusBadgeProps {
  value: string
  kind?: 'status' | 'guardrail'
}

function normalizeValue(value: string) {
  return value.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-')
}

function formatValue(value: string) {
  return value.replaceAll('_', ' ')
}

export function StatusBadge({ value, kind = 'status' }: StatusBadgeProps) {
  return (
    <span className={`status-badge status-badge--${kind}-${normalizeValue(value)}`}>
      {formatValue(value)}
    </span>
  )
}
