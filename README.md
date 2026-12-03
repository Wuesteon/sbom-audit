# sbom-audit

[![ci](https://github.com/Wuesteon/sbom-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Wuesteon/sbom-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[![ci](https://github.com/Wuesteon/sbom-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Wuesteon/sbom-audit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Wuesteon/sbom-audit?label=release)](https://github.com/Wuesteon/sbom-audit/releases)
[![python](https://img.shields.io/badge/python-3.11%2B%2C%20stdlib%20only-blue.svg)](pyproject.toml)
[![container](https://img.shields.io/badge/container-ghcr.io%2Fwuesteon%2Fsbom--audit-blue.svg)](https://github.com/Wuesteon/sbom-audit/pkgs/container/sbom-audit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Portfolio-wide SBOMs, vulnerability audit, secrets scan and EU Cyber Resilience Act evidence for
every repository you own, as a Claude Code plugin or a plain CLI.**

```bash
claude plugin install sbom-audit --marketplace Wuesteon/sbom-audit
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.svg">
  <img alt="Your repositories, GitHub projects, Linux servers and build SBOMs go through one run (syft, osv-scanner, gitleaks, a host check), are checked against OSV.dev, CISA KEV, FIRST EPSS, endoflife.date, the package registries and optionally NVD, and land in a private security/ git repository with AUDIT.md, ISSUES.md, REPORT.html, SECRETS.md, your OpenVEX decisions and the EU CRA commands; Claude then assesses the result and the decisions carry into the next run." src="docs/assets/overview-light.svg" width="100%">
</picture>

Point it at a folder of git repositories. It builds one CycloneDX SBOM per project and branch, audits
them all at once against OSV, CISA KEV, FIRST's EPSS scores and endoflife.date, scans every
repository's history for leaked credentials, optionally checks your Linux servers, and then helps
Claude write an assessment of the result in your session. Decisions are recorded as OpenVEX and kept
in a private `security/` git repository, so the next run and the next incident start from what you
already know.

Most scanners answer per repository and per concern. sbom-audit answers the questions an incident
raises, across the whole portfolio:

- *Which of our projects run this package, on which branch, directly or transitively?*
- *Is it on CISA's actively-exploited list? How likely is it to be exploited in the next 30 days (EPSS)?*
- *Which runtimes and base images are past end of life? Which images float on `latest`?*
- *Did a credential ever land in git history?*
- *What did we decide about this finding last time?*

It only reads git objects (`git archive`, never your working tree) and writes into `security/`. It
never fixes code or opens pull requests; it hands you a prioritised work list instead.

## New in 1.5: the EU Cyber Resilience Act, end to end

From 11 September 2026 manufacturers report actively exploited vulnerabilities and severe incidents
under Art. 14 of the CRA. sbom-audit turns the evidence it already holds into what you have to report,
publish and keep, without ever calling a product compliant:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cra-deadlines-dark.svg">
  <img alt="cra case tracks the Art. 14 deadlines: aware at hour 0, early warning within 24 hours, notification within 72 hours, final report 14 days after a fix for an exploited vulnerability or one month after the notification for a severe incident; each step reads done, due, overdue or waiting, and a copy-paste sheet holds every ENISA SRP field." src="docs/assets/cra-deadlines-light.svg" width="100%">
</picture>

| Question | Command |
|---|---|
| An exploited vulnerability: when are the 24 h early warning and the 72 h notification due, and what goes into each field of ENISA's reporting platform? | `cra case` |
| The fix is out: where is the CSAF 2.0 advisory for `/.well-known/csaf/`? | `csaf build` |
| The authority asks for the technical documentation of release 1.4: what do we hand over, and what is still missing? | `cra techdoc export`, a hashed bundle in Annex VII order |
| Which obligations have evidence, which are missing or stale? | `cra check`, `cra init` for starter documents |
| Firmware and C/C++ libraries OSV cannot see? | opt-in NVD CPE matching |

It submits nothing (ENISA's platform has no API) and never decides whether a case is reportable. Evidence
tooling, not legal advice: [EU Cyber Resilience Act](docs/reference.md#cyber-resilience-act) in the
reference.

## Quickstart

Requirements: Claude Code (or see [Without Claude Code](#without-claude-code)), Python 3.11+
(standard library only), macOS or Linux, and these tools:

```bash
brew install syft osv-scanner gitleaks gh   # git is assumed
```

Install the plugin (the one-line command at the top does the same in one step):

```bash
claude plugin marketplace add Wuesteon/sbom-audit
claude plugin install sbom-audit@wuesteon-plugins
```

Then, in Claude Code, from the folder that holds your repositories (or from inside one repository):

```text
/sbom-audit:setup     # discover repositories, write security/sbom-audit.toml
/sbom-audit:run       # SBOMs, audit, secrets scan, reports, then an assessment
```

Without Claude Code: `python3 <plugin>/scripts/sbom_audit_cli.py setup`, then `… run` (see
[Without Claude Code](#without-claude-code)).

A portfolio of about ten repositories takes a few minutes. Without gitleaks the secrets scan reports
`skipped`, never "clean"; everything else works. Update with
`claude plugin update sbom-audit@wuesteon-plugins`.

## What you get

The run writes a `security/` folder next to your repositories:

| File | Contents |
|---|---|
| `STATUS.md` / `status.json` | One-screen summary of the last run, with deltas since the previous one |
| `AUDIT.md` / `audit.json` | KEV first, then CRITICAL/HIGH per project (production first) with EPSS scores, end-of-life runtimes, floating image tags, outdated direct dependencies |
| `ISSUES.md` / `issues.json` | Work list for a person or an agent: every open issue, most urgent first, with a fix target |
| `REPORT.html` | Management report on one self-contained page that prints to A4/PDF, English or German ([sample](evals/fixtures/security/REPORT.html)) |
| `INVENTORY.md` / `inventory.json` | Every package, image and runtime per project and branch |
| `SECRETS.md` / `secrets.json` | Leaked-credential findings by fingerprint, file and line, never the value |
| `HOSTS.md` / `hosts.json` | Server audit, when enabled |
| `RELEASES.md` / `releases.json` | Released versions under audit, with their support period (with `[releases]`) |
| `sbom/<project>/<branch>.cdx.json` | CycloneDX SBOMs, also one per release tag under audit |
| `vex/<project>.openvex.json` | Your OpenVEX decisions |
| `CRA.md` / `cra.json`, `cra/<product>/` | CRA readiness per product, starter documents, Art. 14 reporting cases, technical documentation bundles per release |
| `csaf/` | CSAF 2.0 advisories laid out for `/.well-known/csaf/`; nothing is uploaded |

Every file and field: [The `security/` folder](docs/reference.md#the-security-folder) in the reference.

Sample from the committed demo fixture [`evals/fixtures/security/AUDIT.md`](evals/fixtures/security/AUDIT.md):

```
### shop-web (production)

**`main`** — 1 vulnerable package version

| Sev | EPSS | Package | Version | Advisories | Fix target | Direct | Manifest | Worst advisory |
|---|---|---|---|---|---|---|---|---|
| HIGH 7.2 | 1.2% | lodash | 4.17.20 | 1 | 4.17.21 | yes | `package-lock.json` | GHSA-35jh-r3h4-6jhm (CVE-2021-23337): Command Injection in lodash |
```

### Released versions (opt-in)

Branches show what you build; for the versions you shipped, add a `[releases]` table to
`security/sbom-audit.toml`. Each run then also audits the newest matching release tags, each with its
own SBOM, through the same pipeline as a branch:

```toml
[releases]
tags = "v*"                 # glob over local tags; version order when every tag is a version, else tag date
keep = 3                    # the newest N tags
support_months = 60         # support period from each tag's date ...
support_until = 2031-12-31  # ... and/or an end date (with both, the later one counts)

[projects."docs-site"]
releases = false            # per project: false, or a table that overrides key by key
```

Findings in a supported release rank like production; releases past their support period are listed
but are not open work. `sbom_audit_cli.py releases --project shop-web --fixed v2.4.0` lists the advisories
no longer present in the SBOM of `v2.4.0` compared with the previous release, with the release that
first held each one and the days in between. That is exactly what it proves: absence from the SBOM,
checked against today's OSV data. In the EU Cyber Resilience Act mapping this is the row
**SBOM per released version** (Annex I Part II (1), Annex VII points 2(b) and 8, Art. 13(8) and (13)
of Regulation (EU) 2024/2847); details and the `releases.json` format:
[Releases](docs/reference.md#releases-an-sbom-per-released-version). Evidence tooling, not legal
advice.

### Build SBOMs (opt-in)

The repository scan reads manifests and lockfiles. When versions come from outside the repository (a
Maven parent or BOM it does not hold, Gradle), it lists them as "version not resolved". A CycloneDX JSON
SBOM from the build fills that gap: `sbom_audit_cli.py import --project shop-api --branch main bom.json`
(or `--tag v2.3.0`) stores it in `security/imports/`, and every later run uses its packages for the
ecosystems it covers, with direct and transitive dependencies from its graph; packages only the
repository scan found stay in the inventory, marked as not in the build SBOM. Every coverage statement
names the imported file and says when it was not built from the scanned commit. Details:
[Imported build SBOMs](docs/reference.md#imported-build-sboms).

## Next to the tools you already use

sbom-audit runs Syft, osv-scanner and gitleaks; it does not replace them, it joins their output across
repositories, branches, releases and servers, and keeps your decisions next to it.

- **Trivy, Grype, osv-scanner on their own** scan one target per call. Use them in CI on every build;
  use sbom-audit for the question "where else is this?" across the portfolio.
- **Dependabot and Renovate** open pull requests per repository. sbom-audit opens none: it ranks what is
  open everywhere (KEV, production, EPSS) and leaves the fix to them or to you.
- **Dependency-Track** is a server you feed SBOMs into. sbom-audit needs no server or database: the
  evidence is plain Markdown and JSON in a git repository you own, and its SBOMs
  are standard CycloneDX JSON that Dependency-Track can import.

## Skills

| Skill | What it does |
|---|---|
| `/sbom-audit:setup` | Checks the tools, discovers repositories, writes the config; optional evidence repo, Dependabot, weekly schedule, pre-commit guard |
| `/sbom-audit:run` | The full pipeline, then prints `STATUS.md` and assesses the result |
| `/sbom-audit:status` | Prints the summary of the last run; writes nothing |
| `/sbom-audit:assess` | Incident sweep, triage and a written assessment; every drafted "not affected" decision is first challenged by a second agent |
| `/sbom-audit:lookup` | "Who uses X?": a package, glob, image or runtime |
| `/sbom-audit:incident` | "Are we affected?": a verdict per project and branch for a CVE, GHSA or PYSEC id (a bare package name falls back to `lookup`) |
| `/sbom-audit:vex` | Records an OpenVEX decision after you confirm it |
| `/sbom-audit:secrets` | `scan`, `report` and `resolve` secrets findings |
| `/sbom-audit:schedule` | Installs or removes a weekly run (launchd on macOS, systemd on Linux) |
| `/sbom-audit:hosts` | Audits Debian/Ubuntu servers over a forced-command SSH key, installing nothing; `accept` writes after you confirm the list, `patch`, `bootstrap` and `unbootstrap` act only after you confirm the host by name |
| `/sbom-audit:cra` | CRA readiness per configured product (`check`); starter documents for the risk assessment, reporting procedure and disclosure policy after you confirm the plan (`init`); Art. 14 reporting cases (`case`): when you became aware, your decision, each submission, the 24 h / 72 h / final-report deadlines and a copy-paste sheet with every field of ENISA's Single Reporting Platform; a technical documentation bundle per release in Annex VII order (`techdoc`); CSAF 2.0 advisories from the audit, releases and VEX decisions (`csaf`); every write after you confirm the plan; never writes into your product repositories and never decides whether a case is reportable |
| `/sbom-audit:settings` | Switches between ask-first and autonomous mode, and turns the session status line on or off |

Skills that write anything show the whole list first and wait for one confirmation. Every skill calls
`plugin/scripts/sbom_audit_cli.py`, which you can also run by hand.

## Two modes

**Ask-first (default).** The plugin installs no hooks and pre-approves nothing but reading files, so
Claude Code asks before every command it runs. Nothing changes in your Claude Code settings.

**Autonomous (opt-in).** `/sbom-audit:settings autonomous` adds allow rules to your
`~/.claude/settings.json` for exactly this plugin's CLI, and only for what reads or writes the local
`security/` folder (`run`, `status`, `lookup`, `incident`, `code`, `issues`, `vex add`, `secrets`,
`hosts check`, `hosts accept`, …), plus web search and fetches from the advisory sources (osv.dev,
GitHub, NVD, CISA, endoflife.date, distro trackers, registries). The audit, the assessment and its
verifier agents then run without interruptions. Never covered, always asked: `setup` (it can change
GitHub settings), `hosts patch|bootstrap|unbootstrap` (they change servers), `gh`, `git` and any other
command. `/sbom-audit:settings ask` removes exactly the rules it added; a backup of your settings is
kept on the first change.

**Session status line (opt-in).** `/sbom-audit:settings hook on` registers a small stdlib script that
prints one line when a session starts (overdue run, class A secrets, new KEV or CRITICAL/HIGH findings),
with no network call.

## Privacy

No source code, SBOM or secret value leaves your machine.

- **Always:** package names, versions or advisory ids go to public databases (osv.dev, endoflife.date,
  the npm/PyPI/JSR registries, api.github.com); the CISA KEV list and FIRST's EPSS file are downloaded
  whole, sending nothing. gitleaks runs locally. Your own git remotes are fetched.
- **Host mode:** your servers are contacted, and their installed package names and versions go to osv.dev.
- **`[schedule] assess = true`:** the weekly run starts a headless `claude -p` session that sends the
  audit results to Anthropic like any Claude Code session.
- **`[assess]`:** `assess draft` (and the scheduled assessment) sends report excerpts to the endpoint you
  name instead: the source status, summary and VEX-suppressed sections of `AUDIT.md`, the inventory
  overview and the open work list (projects, branches, packages, versions, advisories, file paths and
  lines, secret fingerprints but never secret values, no host issues unless you include them).
  `assess draft --dry-run` prints the exact request.
- **`[cra] check_well_known = true`** (off by default): `cra check` fetches `/.well-known/security.txt`
  from each product `url` you configured.
- **`[nvd] enabled = true`** (off by default): `run` asks `services.nvd.nist.gov` for the CVEs of C/C++
  and binary components by CPE vendor and product name (no versions, no project names).

The evidence repository lists your open vulnerabilities, so the plugin refuses to push it to a public
remote. Opt-in features write outside `security/` only after you confirm them: a weekly launchd/systemd
timer, a pre-commit guard in each repository's `.git/hooks`, an SSH audit key
`~/.ssh/sbom-audit_ed25519` and, in host mode, changes to the servers you name. Full table:
[Privacy](docs/reference.md#privacy-what-leaves-your-machine).

## Without Claude Code

Everything the skills do runs through one stdlib Python CLI; other coding agents, plain shells and CI
can call it directly. Install it with pipx (syft, osv-scanner and gitleaks as above):

```bash
pipx install "git+https://github.com/Wuesteon/sbom-audit@sbom-audit--v1.5.2"
sbom-audit setup && sbom-audit run
```

Or use the container, which includes git, syft, osv-scanner and gitleaks at pinned, checksum-verified
versions and runs as a non-root user:

```bash
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  ghcr.io/wuesteon/sbom-audit:1.5.2 run
```

For CI there are two templates: `plugin/templates/github-actions/sbom-audit.yml` for GitHub Actions and
`plugin/templates/gitlab-ci/sbom-audit.gitlab-ci.yml` for GitLab (`include: remote:`; a scheduled run, the
evidence kept as job artifacts). From a clone, the same CLI is `python3 plugin/scripts/sbom_audit_cli.py`.
Run it from the folder that holds your repositories (or pass `--out <path>/security`):

```bash
CLI=/path/to/sbom-audit/plugin/scripts/sbom_audit_cli.py   # or: alias it to sbom-audit
python3 $CLI setup                         # discover repositories, write security/sbom-audit.toml
python3 $CLI run                           # SBOMs, audit, secrets scan, reports (exit 1: findings present)
python3 $CLI status                        # the one-screen summary; writes nothing
python3 $CLI issues --max-priority 3       # the most urgent open issues
python3 $CLI lookup lodash                 # who uses a package, image or runtime
python3 $CLI incident CVE-2021-23337       # are we affected, per project and branch
python3 $CLI vex add shop-web GHSA-35jh-r3h4-6jhm under_investigation --impact "checking the call sites"
```

For a written assessment without Claude, point `[assess]` at any OpenAI-compatible endpoint
(OpenRouter, OpenAI, Gemini's OpenAI-compatible endpoint, Moonshot/Kimi or a local Ollama) and run
`python3 $CLI assess draft`. It writes `reports/<date>-assessment-proposal.md` and records nothing: every
decision in it is an unverified proposal for you to check and then record with `vex add` or
`secrets resolve`. Setup and providers: [Assessment drafts](docs/reference.md#assessment-drafts-without-claude-code-assess-draft).
Instructions for coding agents: [AGENTS.md](AGENTS.md). The full tested command sequence, and which
features need a model: [Using sbom-audit without Claude Code](docs/without-claude-code.md).

## Documentation

- **[Reference](docs/reference.md)**: configuration, the full pipeline, `issues.json`, scheduler,
  secrets, hosts, the `security/` folder, the EU Cyber Resilience Act (what is covered, what is checked, what stays
  with the manufacturer), limitations.
- **[Limitations](docs/limitations.md)**: what the scan does not see (C/C++ and firmware, submodules,
  vendored code), what is not tested yet (scheduler on a Linux server, CI other than GitHub Actions)
  and what data leaves the machine in each mode. Read it before trusting a clean report.
- **[Without Claude Code](docs/without-claude-code.md)**: the plain-CLI command sequence.
- **[CHANGELOG](CHANGELOG.md)**: release notes.
- **[CONTRIBUTING](CONTRIBUTING.md)**: layout, tests, plugin validation, evals and the release steps.

## Development

```bash
python3 -m unittest discover -s tests -t .      # synthetic fixtures; tool-dependent tests skip when a tool is missing
claude plugin validate --strict --profile directory plugin
claude --plugin-dir plugin                       # try the plugin from a checkout
```

## License

MIT, see [LICENSE](LICENSE).
