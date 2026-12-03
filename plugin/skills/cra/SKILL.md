---
name: cra
description: Check the EU Cyber Resilience Act readiness of the configured products, write starter documents (risk assessment, reporting procedure, disclosure policy) after the user confirms them, keep Article 14 reporting cases (actively exploited vulnerability or severe incident) with their 24 h / 72 h / final-report deadlines and an SRP copy-paste sheet, export a hashed technical documentation bundle per release in Annex VII order, and build CSAF 2.0 security advisories from the evidence after the user confirms them.
argument-hint: "check | init <project> [--lang en|de] | case [list | show <case> | open | decide | record] | techdoc [export <project> --release <tag> | verify <bundle> | list] | csaf [list | validate | build <project> <id>]"
allowed-tools: Read
disable-model-invocation: true
---

A readiness overview for the products the user listed under `[cra.products]` in `security/sbom-audit.toml`, built from Regulation (EU) 2024/2847. It shows evidence, never a verdict: never say a product is "compliant", "certified" or "CRA-conform", and keep the caveat that this is evidence tooling, not legal advice. Each obligation gets one status: evidence present (naming the file), missing, stale, or the manufacturer's responsibility.

Route the arguments first. Arguments that start with `init` go to step 2, arguments that start with `case` (or a request such as "we have an exploited vulnerability", "we had an incident", "what is due for the CRA report") go to step 4, arguments that start with `techdoc` (or a request such as "technical documentation", "Annex VII", "bundle for the authority") go to step 5, arguments that start with `csaf` (or a request such as "write an advisory", "publish a CSAF document") go to step 6, everything else (empty or `check`) to step 1. Never pass `$ARGUMENTS` to the CLI unrouted.

## 1. Check

If `[cra.products]` is missing, say that no product is configured and nothing is assumed to be in scope. Ask which projects are products placed on the EU market; the user edits the config (example: `[cra.products."<project>"]` with optional `name`, `branch`, `url`). Do not decide that for them. Then:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra check
```

It reads git objects of the configured branch (never the working tree) and writes `CRA.md` and `cra.json` into the evidence folder; it writes nothing into the product repositories. Read `security/CRA.md` and summarise per product: what is missing, what is stale, and which rows are the manufacturer's responsibility. A product with open KEV findings: point to its reporting procedure (`cra/<project>/art14-procedure.md`) and the Art. 14(2)(a) early warning within 24 hours; do not judge whether the finding is reportable, that is the manufacturer's decision. Exit 2 means no product is configured or the config is invalid.

## 2. Init (starter documents)

With `init <project>` from `$ARGUMENTS`, show the plan first; it writes nothing:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra init <project>
```

Show the printed plan and wait for the user to confirm it once. Existing files are kept, never overwritten. Files listed as "belongs in the product" (`SECURITY.md`, `security.txt`) are proposals under `cra/<project>/proposed-for-repo/`; the user copies them into the product repository. Never copy them yourself and never edit a product repository. Only after the user confirmed:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra init <project> --yes
```

Add `--lang de` or `--lang en` when the user asked for a language (default: `[report] language`). Exit 5 means read-only mode (`SBOM_AUDIT_READ_ONLY=1`): nothing was written; say so.

## 3. Filling in the risk assessment (optional, only on request)

The documents ask questions and leave blanks (`____`). You may walk the user through `cra/<project>/risk-assessment.md` one question at a time, Annex I Part I (2)(a) to (m), then Part II.

- Ask; never answer for them. Write only what the user said, in their words. A question they cannot answer stays `____`.
- Never write that the product is secure, meets a requirement or is compliant. Do not infer answers from the code, the SBOM or the audit; you may point to evidence ("AUDIT.md lists 2 open high findings") and let the user decide what to write.
- Show each edited section before saving it and save only after the user confirms it. Edit only files under `security/cra/`.
- Leave the first line (`sbom-audit cra starter`) in place; tell the user to delete it once every blank is filled in. Until then the document counts as missing. The `Last reviewed:` date is the user's to set.

Afterwards suggest `cra check` again to see the status change.

## 4. Reporting cases (Art. 14)

A case records what the manufacturer knew when, what they decided and when they submitted each report to ENISA's Single Reporting Platform (SRP). The tool computes the deadlines (early warning: awareness + 24 h; notification: awareness + 72 h; final report: 14 days after a fix or mitigation is available for a vulnerability, one month after the notification for an incident) and writes `cra/<project>/cases/<case>/srp.md`, every SRP field in the platform's order. It never submits anything (the SRP has no API) and never decides whether a case is reportable.

Reading (writes nothing):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra case list          # open cases; --all includes closed
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra case show <case>   # deadlines, missing required fields
```

Lead with what is due and when, in UTC and in the user's time; then the required SRP fields that are still empty for the next stage.

Opening a case. Ask, never assume:

- the product (a project under `[cra.products]`),
- a vulnerability id (`--vuln CVE-…`, GHSA, OSV or EUVD id) or, for an incident, a short title (`--incident "…"`; the title stays in `case.json` and `srp.md` and is never written to `log.md`, STATUS.md or REPORT.html),
- the moment the manufacturer became aware, with its time zone (`2026-12-05T21:40+01:00`, or `now`). It starts the clock; never guess it from the audit date or the CVE's publication date. A time without a zone is refused.

Then show the plan (writes nothing):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra case open <project> --vuln <id> --aware <time>
```

Show what will be recorded and get one explicit confirmation. Only then run the same command with `--yes`. `decide` and `record` work the same way: plan first, `--yes` after the confirmation.

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra case decide <case> reportable|not_reportable --reason "<the user's words>"
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra case record <case> <step> [--at <time>] [--reference <SRP reference>]
```

- The decision is the manufacturer's. Never suggest which way it goes and never write a reason the user did not give. You may point to facts (KEV listed, EPSS score, the product's version is affected per AUDIT.md) and to `cra/<project>/art14-procedure.md`. Before a decision the clock runs anyway; say so.
- Steps: `early_warning`, `notification`, `final_report` (submissions to the SRP: only after the user says they submitted, with the time they submitted and the SRP reference if they have one), `measure_available` (a fix or mitigation became available: starts the 14-day final-report clock), `users_informed` (Art. 14(8)). The CLI refuses steps out of order, future times and duplicates; a correction is `record … --correct`, which keeps the earlier entry.
- Never say a case is "reported", "closed" or "compliant" unless the CLI output says the step was recorded.
- The SRP counts its 72 h from 48 h after the early-warning submission (ENISA SRP FAQ 26), so it may show the notification due earlier than the case does; `show` and `srp.md` give both.

Filling in the SRP answers (only on request): `answers.md` in the case folder has one section per SRP field the manufacturer has to answer. Walk through the required fields of the next stage one at a time. Write only what the user dictates, in their words, in English (the SRP is English only); keep each answer within the field's length limit that `show` prints. Never write severity, impact, root cause or a malicious actor yourself; you may quote facts the sheet already shows. Show each edited section and save only after the user confirms. Then run `cra case show <case>`: it reads `answers.md` and lists what is still missing (it writes nothing). `srp.md` is rewritten by the next `decide`/`record`, `cra check` or `run`.

## 5. Technical documentation export (Art. 31, Annex VII)

The export copies the evidence the tool holds for one released version (its SBOM, its `releases.json` row, an audit excerpt, the VEX file, the CRA overview, the documents in `cra/<project>/`, the Art. 14 cases, CSAF advisories) into `security/cra/<project>/techdoc/<tag>/`, with `TECHDOC.md` (Annex VII point by point: attached, partly attached, starter, or manufacturer to supply), `bundle.json` and `SHA256SUMS`. A bundle is never changed: exporting again writes `<tag>-2`.

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra techdoc list
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra techdoc export <project> --release <tag> [--tar]   # plan only
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" cra techdoc verify <project>/<label>                   # exit 1 changed, 2 unreadable
```

Ask which release (tag) the bundle is for; without `--release` it covers the branch and is labelled with today's date. Show the plan (the status per point, the retention date, the inputs not found) and add `--yes` only after the user confirms. Then name the points marked "manufacturer to supply" and the file name each expects in `cra/<project>/` (the plan's notes give them); offer `cra init` for starters, but write the manufacturer's content only in the user's words. Never say the documentation is complete or the product compliant; the retention date uses the tag date as the date of placing on the market, so say that the user should confirm it. If no declaration of conformity exists the bundle contains a starter with the Annex V items left blank: the declaration and its signature are the manufacturer's.

Exit 2 means a refused step or an invalid config (the message says what to fix), exit 5 read-only mode: nothing was written; say so.

## 6. CSAF advisories

A CSAF 2.0 document (OASIS Standard, 18 November 2022) per product and vulnerability, built only from the evidence folder: releases from `releases.json` become the product tree, a finding of a release in `audit.json` makes it `known_affected`, a release where the advisory no longer matches makes it `fixed` (with a `vendor_fix` remediation naming that release), an OpenVEX statement overrides both (`not_affected` becomes `known_not_affected` with its justification as a flag). The advisory summary is quoted from OSV with its reference; a release without evidence is left out, never guessed. It needs `[csaf]` with `publisher_name` and `publisher_namespace` (an https URL); exit 2 prints the fix. Publishing the advisory and its content stay the manufacturer's decision.

Reading (writes nothing):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" csaf list
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" csaf validate [<file>]   # CSAF 2.0 mandatory tests; exit 1 on failures
```

Building. Ask for the project, the vulnerability id and the status (`draft` by default; `interim` or `final` are listed in `csaf/white/index.txt`), then show the plan:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/sbom_audit_cli.py" csaf build <project> <id> [--status draft|interim|final] [--category csaf_security_advisory|csaf_vex]
```

Show the product status per release and the version it would get, and get one explicit confirmation. Only then run the same command with `--yes`. Changed content gets a new version and revision-history entry; identical content is left unchanged.

- `--description`, `--remediation` with `--remediation-category`, `--title` and `--summary` carry the user's own words only. Never write a description, impact or workaround for them. When the CLI asks for `--description` (no summary in the audit) or for a remediation (an affected release without a fixed one, required for `csaf_vex`), ask the user.
- `--sign <key id>` signs with the local gpg; without it the output says "unsigned". Never pick a key yourself.
- The tool uploads nothing. Tell the user to publish `csaf/white/` and `csaf/provider-metadata.json` under `/.well-known/csaf/` themselves, and to review `provider-metadata.json` first.

Exit 2 means a refused build or an invalid config, exit 5 read-only mode: nothing was written; say so.
