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

# Optional. Count the alarms against the account-wide free quota first.
# alarms = {
#   functions           = ["push"]
#   throttles           = true
#   invocations_per_day = true
# }
# alarm_action_arns_primary   = ["arn:aws:sns:eu-central-1:000000000000:push-relay-alarms"]
# alarm_action_arns_secondary = ["arn:aws:sns:eu-west-1:000000000000:push-relay-alarms"]