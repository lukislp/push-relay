output "dashboard_name" {
  description = "Name of the CloudWatch dashboard."
  value       = aws_cloudwatch_dashboard.this.dashboard_name
}

output "dashboard_body" {
  description = "JSON body of the dashboard, so the same dashboard can be published under a second name."
  value       = aws_cloudwatch_dashboard.this.dashboard_body
}
