# Security Policy

## Supported versions

Only the latest release, and the latest commit on `main`, receive security fixes. Update the plugin with
`claude plugin update vuln-hunt@vuln-hunt`, or, for an install pinned to a release, as
[Install a release](README.md#install-a-release) describes.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through [GitHub private vulnerability reporting](https://github.com/developingchet/vuln-hunt/security/advisories/new) (the **Security** tab, then **Report a vulnerability**).

Please include:
- the vuln-hunt version or commit and the Claude Code version
- how you installed and ran it (plugin or manual install, launcher or not, attestation or not, static or dynamic
  mode)
- steps to reproduce, and the impact you expect

GitHub keeps the report confidential until the advisory is published.

Reproduce a problem only in repositories and systems you own or are authorized to test. Do not include
third-party code, or an unfixed vulnerability in someone else's repository, in a report.

## Response timeline

These are targets, not guarantees:

- Acknowledgement within 3 business days.
- A status update within 7 business days.
- A fix within 30 days of a confirmed reproduction. Critical issues (CVSS 9.0 or higher) are expedited on a best-effort basis.

Disclosure is coordinated with the reporter, who is credited unless they prefer otherwise.

## Scope

In scope:
- a scanned repository making a research worker run commands, write files or reach the network despite its tool restrictions
- the attestation helper, wrappers or installer executing a `git`, `node` or `claude` binary from inside the scanned repository
- the reporter writing outside `.vuln-hunt/runs/<runId>/`, or following a link or reparse point out of it
- the attestation helper running a command that the scanned repository or one of its submodules configures, such as a
  content filter, external diff or hook
- strict provenance accepting a stale or altered attestation
- repository content keeping a changed path, or a file that searches cannot see, out of the attestation without the
  attestation marking it

Out of scope:
- false positives or missed vulnerabilities in scan results (report these as public bug reports; see [CONTRIBUTING.md](CONTRIBUTING.md))
- problems in Claude Code or the models themselves (report those to Anthropic)
- dynamic mode run without the external containment it asserts; see [ISOLATION.md](ISOLATION.md)
- prompt injection that only changes model output and does not cross a tool or file boundary
