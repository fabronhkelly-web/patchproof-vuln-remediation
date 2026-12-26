output "dashboard_name" {
  description = "The SLA dashboard."
  value       = aws_cloudwatch_dashboard.sla.dashboard_name
}

output "dashboard_url" {
  description = "Console URL (sign in first)."
  value       = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/${aws_cloudwatch_dashboard.sla.dashboard_name}"
}

output "metric_count" {
  description = "Custom metrics the dashboard reads (the free tier covers 3 dashboards of up to 50 metrics each)."
  value       = sum([for w in local.widgets : length(try(w.properties.metrics, []))])
}
