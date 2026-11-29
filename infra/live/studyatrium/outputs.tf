output "function_urls" {
  description = "Function URLs by region and role. Configure them in the edge Worker."
  value = {
    (var.primary_region)   = module.primary.function_urls
    (var.secondary_region) = module.secondary.function_urls
  }
}

output "edge_user_name" {
  description = "IAM user whose access key the owner creates for the Worker (docs/ops/aws-setup.md)."
  value       = module.edge.user_name
}

output "ssm_paths" {
  description = "Where the owner places this app's keys, per region."
  value = {
    (var.primary_region)   = module.primary.ssm_path
    (var.secondary_region) = module.secondary.ssm_path
  }
}

output "alarm_count" {
  description = "Alarms created by this app, to budget the free alarm quota per account."
  value       = module.primary.alarm_count + module.secondary.alarm_count
}