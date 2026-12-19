# FortiSOAR Playbook Builder by Jimit Patel (unofficial)

An agent skill that builds, modifies and reviews **FortiSOAR playbooks** as
complete, importable JSON exports — alert triage, incident response,
investigations, IOC enrichment, phishing analysis, threat hunting,
FortiSIEM / FortiAnalyzer queries, response actions, client approval links and
PDF / HTML / Excel / CSV reports.

Author: **Jimit Patel** · Version 1.1.12 · See `reference/changelog.md` for history.

## Why it exists

A generated FortiSOAR playbook usually fails in one of two quiet ways: it
imports and then does nothing (a reference that resolves to empty, a loop over
an empty list, a field the parser never fills), or it runs and tells the analyst
nothing useful. Every rule in this skill was written after one of those
happened on a real appliance, and each mechanical one is a step in
`reference/validation-checklist.md`.

## What is inside

| Path | Purpose |
|---|---|
| `SKILL.md` | The instructions the agent follows — start here |
| `reference/` | Schema, step types, conventions, triggers, connector behaviour (FortiGuard, VirusTotal, CrowdStrike, FortiSIEM, email ingestion, WinRM), 44 documented pitfalls, reports |
| `reference/validation-checklist.md` | Every check a playbook must pass before delivery, with ERROR / WARN / INFO severity |
| `reference/verified-attributes.md` | FortiSIEM attributes confirmed to be filled in, by event type. The full list of about 7,000 attributes, with display names, types and descriptions, is in the [tools repository](https://github.com/git-Jimit/fortisoar-playbook-tools); share that file with Claude if you want names checked against it |
| `examples/` | A verified reference playbook and two real-world samples |

## The validator, the config extractor and the PDF engine

These are optional programs in a separate repository,
[fortisoar-playbook-tools](https://github.com/git-Jimit/fortisoar-playbook-tools).
The skill does not need them: it carries the same checks as
`reference/validation-checklist.md`, the config harvest as instructions in
`reference/conventions.md`, and the PDF method in `reference/reports.md`.

The validator needs only Python 3 and works on any FortiSOAR playbook export,
generated or hand-built. It exits non-zero on errors. **ERROR** means the playbook will fail or silently
do nothing; **WARN** means it will run but something will hurt at run time;
**INFO** marks an accepted exception such as an unattached spare step. Exports
made by hand in the FortiSOAR designer commonly show warnings — use them as a
review list.

## Give it good inputs

The skill works best when you provide, up front:

1. How the playbook should start (manual, on create/update, schedule, API, sub-playbook).
2. One real `sourcedata` sample from the module it runs on.
3. Any playbook export from **your** FortiSOAR that uses the connectors involved —
   connector config ids differ between installations.
4. On a multi-tenant instance, which client the playbook is for.

Without these it still builds, states its assumptions and tells you exactly
what to confirm after import.

## Compatibility notes

Behaviour was measured on a FortiSOAR 8.0.0 lab appliance and on several production installations. Some
details — notably the code-snippet sandbox's restrictions and connector config
ids — differ between installations; the skill writes portable code by default
and flags instance-specific values for you to confirm.
