# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting:
https://github.com/lukislp/push-relay/security/advisories/new

If you cannot use GitHub, email the maintainer at koerber.lukas@t-online.de with "SECURITY" in the
subject line instead.

Do not open a public issue, discussion or pull request for a security problem. If you are not sure
whether something is a vulnerability, report it privately anyway.

A useful report has the affected version or commit, how the relay is deployed (container or other
runtime), steps to reproduce and the impact you expect. Never include a real provider key,
certificate or token; if one leaked, revoke it first.

## What happens after you report

push-relay has one maintainer, so these are targets one person can actually meet:

| Step | Target |
| --- | --- |
| Acknowledgement of the report | within **3 days** |
| First assessment (accepted, needs more information, or not a vulnerability, with a CVSS severity) | within **14 days** |
| Fix released for **critical** and **high** severity | within **30 days** of acceptance |
| Fix released for **medium** and **low** severity | within **60 days**, or with the next regular release |

The process:

1. **Triage.** The maintainer reproduces the issue in the private advisory, agrees on a severity
   with the reporter and decides whether it is in scope (below).
2. **Fix.** The fix is developed in the advisory's private fork or on a branch that does not reveal
   the vulnerability. It comes with a regression test ([CONTRIBUTING.md](CONTRIBUTING.md#tests))
   and ships through the normal release pipeline.
3. **CVE and advisory.** For an accepted vulnerability, the maintainer requests a CVE through GitHub
   (GitHub is a CVE Numbering Authority). The advisory is published once the fixed release is out.
4. **Disclosure.** The default is coordinated disclosure: the details go public with the advisory,
   once the fix is released or after 90 days, whichever comes first. A different date can be
   agreed with the reporter.
5. **Credit.** Reporters are credited by name or handle in the advisory, unless they ask not to be.

If a target slips, the reporter is told why and gets a new date. If you get no acknowledgement
within 7 days, comment on the advisory again or send an email.

## Scope

The relay sends push notifications with keys that belong to the publisher of an app. **In scope:**
anything in this repository that could let a caller push without a valid ticket and signature,
read or leak a provider key, a ticket or alert content, bypass the abuse limits, or make the relay
act on a request it should have refused; and the workflows, container image and templates of this
repository.

**Out of scope here:** vulnerabilities in GitHub, in a push provider or in a dependency (Dependabot
tracks those; report them upstream), and findings that need an already compromised runner,
repository owner account or provider key.

## Supported versions

Only the latest tagged release and the `main` branch receive security fixes. There are no
maintenance branches.

## Security baseline

- Secrets never go into the repository: `.gitignore` excludes key and environment files, and
  secret scanning with push protection is on.
- Every GitHub Action is pinned to a full commit SHA, workflows start from read-only token
  permissions, and CI runners restrict outbound traffic.
- CodeQL, `govulncheck`, dependency review and the OpenSSF Scorecard run on the repository.
