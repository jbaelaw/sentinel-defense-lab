interface MetricCardProps {
  label: string
  value: number
  trend: string
}

export function MetricCard({ label, value, trend }: MetricCardProps) {
  return (
    <article className="metric-card">
      <p className="eyebrow">{label}</p>
      <strong>{value}</strong>
      <span>{trend}</span>
    </article>
  )
}
