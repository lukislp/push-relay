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

locals {
  widgets = concat([local.title_widget], local.metric_widgets)

  # The grid of the relay widgets: a title row of 2, then one row of 6 per metric family.
  section_height = 2 + length(local.families) * 6

  # Extra sections for the home dashboard only: a markdown header, then one full-width chart per metric
  # family with one series per function, all read from the section's own region. They start below the
  # relay's rows.
  extra_widgets = flatten([
    for si, sec in var.extra_sections : concat(
      [{
        type   = "text"
        x      = 0
        y      = local.section_height * (si + 1)
        width  = 24
        height = 2
        properties = {
          markdown = "# ${sec.title}\nLambda functions ${join(", ", [for f in sec.functions : "`${f}`"])} in ${sec.region}. Period ${var.period_seconds / 60} minutes."
        }
      }],
      [
        for fi, f in local.families : {
          type   = "metric"
          x      = 0
          y      = local.section_height * (si + 1) + 2 + fi * 6
          width  = 24
          height = 6
          properties = {
            title   = f.title
            view    = "timeSeries"
            stacked = false
            region  = sec.region
            period  = var.period_seconds
            yAxis   = { left = { min = 0 } }
            metrics = concat([
              for fn in sec.functions : [
                for s in f.stats : [
                  "AWS/Lambda", f.key, "FunctionName", fn,
                  { region = sec.region, stat = s.stat, label = "${fn}${s.suffix}" },
                ]
              ]
            ]...)
          }
        }
      ]
    )
  ])
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = "${var.name_prefix}-${var.app_id}"

  dashboard_body = jsonencode({
    widgets = local.widgets
  })
}
