# Example values. Copy to a file outside the repository (or supply the same
# values as TF_VAR_* environment variables) and replace every placeholder.
# Nothing in this file is real.

app_id       = "studyatrium"
account_id   = "000000000000"
profile_path = "profiles/studyatrium.json"

# The host servers sign: lower case, no port when it is the default one of https. A placeholder.
public_host = "push.example.invalid"

# The zip is built elsewhere. For the phase 0 gate a stub is enough
# (docs/ops/aws-setup.md, section "Phase 0 gate").
package_path = "build/relay.zip"
package_hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

# Needs the account concurrency quota raised first, in both regions.
register_reserved_concurrency = 2
push_reserved_concurrency     = 5

# Alarms (Throttles and Errors on both functions) are on by default: 8 alarms per app. Narrow them if the
# account-wide free quota of 10 is needed elsewhere.
# alarms = {
#   functions           = ["push"]
#   invocations_per_day = true
# }
# The alarm e-mail address is a sensitive value that is never committed: supply it as TF_VAR_alarm_email
# (the pipeline reads the GitHub environment secret ALARM_EMAIL). Empty means no subscription.
# alarm_action_arns_primary   = ["arn:aws:sns:eu-central-1:000000000000:push-relay-alarms"]
# alarm_action_arns_secondary = ["arn:aws:sns:eu-west-1:000000000000:push-relay-alarms"]

# Also publish the dashboard as CloudWatch-Default, which the CloudWatch Overview home page shows. Only one
# app per account may set this. The pipeline reads the GitHub environment variable TF_VAR_home_dashboard.
# home_dashboard = true
# Show other projects' Lambda functions on CloudWatch-Default too, below the app's rows (needs home_dashboard).
# The pipeline reads the GitHub environment variable TF_VAR_home_dashboard_extra as JSON.
# home_dashboard_extra = [
#   {
#     title     = "Voice bridge (StudyAtrium)"
#     region    = "eu-west-1"
#     functions = ["voice-bridge-studyatrium-skill", "voice-bridge-studyatrium-link"]
#   },
# ]
