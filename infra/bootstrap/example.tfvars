# Example values; nothing here is real. Keep the real file outside the repository.
account_id                  = "000000000000"
github_owner                = "example-owner"
github_repository           = "example-repo"
github_repository_id        = "0"
github_owner_id             = "0"
state_bucket_name           = "replace-with-a-globally-unique-name"
state_access_principal_arns = ["arn:aws:iam::000000000000:user/replace-with-the-bootstrap-identity"]
budget_email                = "owner@example.invalid"
# Optional: one key rotation role per app (ADR 0002).
# rotation_apps = ["example-app"]