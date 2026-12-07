output "dashboard_name" {
  description = "Name of the CloudWatch dashboard."
  value       = aws_cloudwatch_dashboard.this.dashboard_name
}

output "dashboard_body" {
  description = "JSON body of the dashboard, so the same dashboard can be published under a second name."
  value       = aws_cloudwatch_dashboard.this.dashboard_body
}

output "home_dashboard_body" {
  description = "JSON body for the CloudWatch home dashboard: the dashboard's own body followed by the extra sections. Without extra sections it is exactly dashboard_body."
  value = length(var.extra_sections) == 0 ? aws_cloudwatch_dashboard.this.dashboard_body : jsonencode({
    widgets = concat(local.widgets, local.extra_widgets)
  })
}
