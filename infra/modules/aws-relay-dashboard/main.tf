# One CloudWatch dashboard per app instance. A dashboard is created in one region but each metric of
# a widget can name its own region (CloudWatch dashboard body, metric widget: the "region" property and
# the per-metric "region" option), so one dashboard shows both regions side by side.
# It reads built-in Lambda metrics only: no log group, no extra metric, nothing that costs.
# Rows are metric families, columns are the two functions; each chart has one series per region.

locals {
  regions = sort(keys(var.function_names_by_region))
  roles   = ["register", "push"]

  # Metric families: CloudWatch metric name, chart title and the statistics drawn per region.
  families = [
    { key = "Invocations", title = "Invocations (sum)", stats = [{ stat = "Sum", suffix = "" }] },
    { key = "Errors", title = "Errors (sum)", stats = [{ stat = "Sum", suffix = "" }] },
    { key = "Throttles", title = "Throttles (sum)", stats = [{ stat = "Sum", suffix = "" }] },
    { key = "Duration", title = "Duration in ms (p50, p99)", stats = [{ stat = "p50", suffix = " p50" }, { stat = "p99", suffix = " p99" }] },
    { key = "ConcurrentExecutions", title = "Concurrent executions (max)", stats = [{ stat = "Maximum", suffix = "" }] },
  ]

  title_widget = {
    type   = "text"
    x      = 0
    y      = 0
    width  = 24
    height = 2
    properties = {
      markdown = "# ${var.name_prefix} ${var.app_id}\nLambda functions `register` (left) and `push` (right) in ${join(" and ", local.regions)}. Period ${var.period_seconds / 60} minutes."
    }
  }

  metric_widgets = flatten([
    for fi, f in local.families : [
      for ri, role in local.roles : {
        type   = "metric"
        x      = ri * 12
        y      = 2 + fi * 6
        width  = 12
        height = 6
        properties = {
          title   = "${f.title}: ${role}"
          view    = "timeSeries"
          stacked = false
          region  = var.region
          period  = var.period_seconds
          yAxis   = { left = { min = 0 } }
          # One row per series. concat (not flatten, which would also dissolve the rows).
          metrics = concat([
            for r in local.regions : [
              for s in f.stats : [
                "AWS/Lambda", f.key, "FunctionName", var.function_names_by_region[r][role],
                { region = r, stat = s.stat, label = "${r}${s.suffix}" },
              ]
            ]
          ]...)
        }
      }
    ]
  ])
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = "${var.name_prefix}-${var.app_id}"

  dashboard_body = jsonencode({
    widgets = concat([local.title_widget], local.metric_widgets)
  })
}
