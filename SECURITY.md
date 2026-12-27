# Security policy

## Reporting a problem

Use [Report a vulnerability](https://github.com/hasanyahsitr/grantgate/security/advisories/new) if private reporting is available. Otherwise contact the maintainer privately at [@hasanyahsi.dev](https://www.instagram.com/hasanyahsi.dev/) and ask for a secure channel. Send only a short description until a channel is agreed. Do not post sensitive details in a public issue.

Include your OS, GrantGate version or commit, launch mode, agent version and a minimal reproduction using a disposable private repository or the mock test harness. Explain the expected and observed decision. Remove tokens, App keys, sign-in files, private repository names, paths, personal data and raw audit databases.

## Scope of the preview

We investigate reports against the latest preview and the default branch. No independent security audit or support SLA is claimed.

- Protect the desktop account, policy, application binaries and local database. The gateway only governs traffic sent to it. Local agents can have other ways to reach GitHub.
- Install the GitHub App only on intended repositories. Review the actual diff and head SHA and keep native branch protections. A successful approval does not by itself confirm a merge.
- Isolated mode passes a temporary copy of the model login into the container. Container code can read that login and has outbound network access. Never paste secrets into tasks. Use trusted images and test data.
- Use the system keychain on Windows. Unix configurations may use restricted files when the native backend is unavailable. Protect backups of the original policy, database and secret material together. Never include them in bug reports.
- Revoke affected sessions and rotate exposed credentials at the issuer if disclosure is suspected. Inspect the GitHub audit trail and verify changes before continuing.
