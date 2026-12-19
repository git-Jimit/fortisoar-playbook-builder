# Changelog

Newest first. Each entry records what was measured, not only what changed.

## 1.1.12 — less text in the plugin (2026-12-19)

- The plugin directory could not finish its automatic search of 1.1.11 and
  asked for less text. The largest file, `fortisiem_event_attributes.txt`
  (7,030 bare attribute names, over a fifth of all the text), is removed.
- The same names, with display names, types and descriptions, stay available as
  `fortisiem_event_attributes.csv` in the tools repository. Share that file
  with Claude to check names against it.
- `verified-attributes.md`, which lists what event types actually fill in,
  stays. For any other attribute the skill asks for one raw event.

## 1.1.11 — single release (2026-12-19)

- The repository now starts from this release, and earlier releases are
  withdrawn. The content is the same as 1.1.10. The entries below stay as a
  record of what changed.

## 1.1.10 — generic module name in the example (2026-12-19)

- The reference playbook and the matching snippet in `step-types.md` now use
  the generic module name `blocked_ips`. It stands for a custom module, so
  replace it with the module name on your own instance. The playbook's steps
  and logic are unchanged.

## 1.1.9 — no hidden characters (2026-12-19)

- The plugin directory refused 1.1.8 because one file held a character that
  does not show on screen. It was a literal byte-order mark in the CSV section
  of `reports.md`, where the text names the character to write. The text now
  gives its three bytes as visible hex codes.
- All files were scanned for zero-width, direction, control and other
  invisible characters. That was the only one.
- The lists of builtins the sandbox bans now name eval and exec as plain text.
  The directory's download-and-run warning appeared on exactly the three files
  that had them in code formatting. The lists are unchanged.

## 1.1.8 — no images in the plugin (2026-12-08)

- The plugin directory refused 1.1.7 because its automated review cannot
  check images, and asks plugins to leave out images they do not need. The
  plugin's only image, its icon, was not used by the plugin
  itself (the directory keeps its own copy of the listing icon), so it is
  removed. The plugin now holds only Markdown, JSON, text and the license.
- 1.1.7 cleared the display-name finding.

## 1.1.7 — the maker in the name (2026-12-05)

- The plugin directory asks that a plugin named after another company's
  product shows who makes it. The display name is now "FortiSOAR Playbook
  Builder by Jimit Patel", and both READMEs say the plugin is unofficial. The
  plugin's id (`fortisoar-playbook-builder`) is unchanged, so installs and
  links keep working.
- 1.1.5 passed the directory's 500 KiB text check.

## 1.1.6 — clearer scope in the description (2026-12-05)

- The skill description now says when not to use it: FortiSOAR connector
  development, other SOAR platforms (Splunk SOAR, Cortex XSOAR, Falcon Fusion),
  and FortiSIEM rules or parsers outside a playbook. Claude picks the skill
  only for FortiSOAR playbook work.

## 1.1.5 — under the directory's 500 KiB text limit (2026-12-05)

- The plugin directory accepts at most 500 KiB of text from organizations that
  aren't Verified. 1.1.4 held 696 KiB, of which the two FortiSIEM attribute
  files were 337 KiB.
- `fortisiem_event_attributes_1.txt` and `_2.txt` are replaced by one
  `fortisiem_event_attributes.txt` with the same 7,030 attribute names, one per
  line (100 KiB). Grepping it confirms a name is valid, as before.
- The full list, with display names, value types and descriptions, moved to
  `fortisiem_event_attributes.csv` in the tools repository
  (https://github.com/git-Jimit/fortisoar-playbook-tools). `verified-attributes.md` now says how to map a display name
  without it.
- The plugin now holds about 460 KiB of text.

## 1.1.4 — no install commands in the plugin (2026-11-26)

- The plugin directory now asks plugins from organizations that aren't
  Verified to leave download-and-run commands out of their files, documentation
  included. The README's manual install now links the latest release, the
  skills CLI option links the project website's install steps, the optional
  validator is described without a command line, and the two reachability
  checks (`email-ingestion.md`, `winrm-edl.md`) describe the request and its
  expected status instead of giving a `curl` command. The plugin install steps
  in the README point to the project website instead of listing commands.
- The skill no longer tells Claude to fetch or run the tools repository's
  programs (`validation-checklist.md`, `conventions.md`, `no-access-checklist.md`,
  `reports.md`, `SKILL.md`): the written checklist is the check, and a tool's
  output is used only when the user shares it. The directory flagged these as
  download-and-run text (`RUNTIME_FETCH_EXEC`).

## 1.1.3 — directory file-type rules (2026-11-12)

The Claude plugin directory accepts scripts and programs only from Verified
organizations, so the plugin now holds only Markdown, JSON, text and its icon.

- **Programs moved** to github.com/git-Jimit/fortisoar-playbook-tools:
  `validate_playbook.py`, `extract_connector_configs.py` and
  `pdf_report_engine.py`. The validator there now also enforces the new layout
  rules, so it matches the checklist:
  - descriptions over 255 characters;
  - steps off the grid, or sharing a position;
  - routes that lead back to an earlier step.
- **The validator became a written checklist**, `reference/validation-checklist.md`.
  Every check it ran is there with its ERROR / WARN / INFO severity, and the
  0 errors / 0 warnings delivery bar is unchanged.
- **Config harvest** is now step-by-step instructions in `conventions.md`.
- **PDF method** is described in `reports.md`: fonts, text measuring, page model,
  PDF file structure, file staging through `zipfile`, upload with
  `upload_file_to_cyops`.
- **Attribute lists** `fortisiem_event_attributes_1.csv` / `_2.csv` are now
  `_1.txt` / `_2.txt`, with the same content: 7,030 attributes.
- **Excel, CSV and other file reports** (`reports.md`, from a production
  playbook):
  - `.xlsx` built with `zipfile` alone: the parts list, inline-string cells,
    styles, frozen header, autofilter and print setup;
  - CSV quoting, the BOM for Excel and the formula-injection guard;
  - JSON / TXT output;
  - delivering a file: mailed from `/tmp` or from a FortiSOAR attachment, and
    attached to the record.
- **New layout and description rules** (`SKILL.md`, `playbook-schema.md`,
  checklist sections 1.3, 3 and 4.2), verified on a live appliance:
  - `left` = 125 + 175 × column, `top` = 30 + 135 × row, as strings;
  - the main flow goes down one column, with branches to the right;
  - no shared positions, and no routes back to an earlier step (use `do_until`
    or `for_each`);
  - playbook `description` at most 255 characters.
  These replace the old left-to-right spacing advice.
- **Examples:** all three are re-laid on the grid, and the two long descriptions
  are shortened. The steps, routes and arguments are unchanged. Validator
  results are unchanged: 0 / 0 for the reference, and 2 and 12 warnings for the
  two samples.

## 1.1.2 — directory listing details (2026-10-29)

- Listing metadata: display name, documentation and support links, and a
  privacy policy (the plugin collects no data). No change to how the skill
  behaves.

## 1.1.1 — directory review fixes (2026-10-29)

- Plain-text wording where the directory scan read a file path or command as
  something the plugin runs. No change to how the skill behaves.

## 1.1.0 — public release cleanup (2026-10-29)

- Examples carry no instance-specific values: the FortiSIEM sample's collection
  is now "FortiSIEM Event Search", and its FortiSIEM and code-snippet steps,
  like the reference playbook's two code-snippet steps, use the empty config
  (the instance's default). AbuseIPDB and FortiGuard keep the defaults listed in
  `connector-configs.md`. Validator results are unchanged: 0 / 0, 2 and 12
  warnings.
- `step-types.md` §8: the code-snippet example uses the empty config instead of
  one instance's uuid.
- `assets/pdf_report_engine.py`: the report time zone is set by
  `REPORT_UTC_OFFSET_MINUTES` and `REPORT_TZ_LABEL` (default UTC) instead of a
  hard-coded UTC+05:30.
- This changelog: the pre-release history is summarised below. Every rule it
  recorded is already in `pitfalls.md`, the other reference files or the
  validator.

## 1.0.1 — directory readiness (2026-10-29)

- Added a plugin icon for the directory listing.
- Split `fortisiem_event_attributes.csv` into `fortisiem_event_attributes_1.csv`
  and `_2.csv` so every file stays under the plugin directory's 256 KiB limit.
  Content is unchanged: 7,030 attribute rows in total.

## 1.0.0 — first public release (2026-10-29)

First public release, published as a Claude Code plugin under the MIT License.
The content is the result of the development history below, validated on a
FortiSOAR 8.0.0 lab appliance and several production installations.

## Development history (before 1.0.0)

The skill went through about twenty internal builds before release. Each round
built real playbooks with it — blocked-indicator revalidation, phishing
analysis, a scheduled housekeeping report, failed-login and IPS triage, alert
backlog sweeps, FortiSIEM enrichment and response, ransomware and endpoint
investigations — ran them on a lab appliance or production instances, and
turned every failure into a pitfall, a reference correction or a validator
check. In outline:

- **Running beats reading.** The most damaging defects passed every static
  check and were found only by executing the playbook: parallel `for_each`
  results joined by index attached 6 of 10 enrichments to the wrong indicator
  (pitfall 23); an empty `for_each` stub killed three generated playbooks on
  their third step (pitfall 22); Find Records read with `.data` returned nothing
  and the run finished green (pitfall 24); a string `query.limit` was ignored
  and a sweep covered 30 of 550 alerts while reporting full coverage (pitfalls
  25, 31, 32).
- **Every defect that got fixed had a validator check behind it; every defect
  that survived was documented in prose only.** Hence the delivery bar of
  0 errors and 0 warnings, and a validator that grew to cover step-reference
  resolution, unread Configuration keys, fan-out vs chaining, `ignore_errors`,
  date filters, canvas overlap, unknown step types, sub-playbook argument names,
  oversized snippet inputs and Jinja syntax in every argument.
- **Measured, not assumed.** The code-snippet sandbox's banned builtins were
  measured call by call (and corrected in both directions); connector versions
  were shown not to be enforced while config uuids are; FortiGuard's config
  uuid held on every instance seen while code-snippet, FortiSIEM and VirusTotal
  configs vary.
- **Validated against production.** Four rules that were right on the lab but
  wrong on production (`isinstance`, `vars.result` in a step's own variables,
  underscore step references, canvas overlap on hand-laid exports) were relaxed
  after running the validator over playbooks that demonstrably run in
  production.
- **Useful, not merely valid.** A canonical reference playbook verified end to
  end against known-correct answers, the "what finished means" table, and
  substance checks for enrichment without verdicts and analyst views that dump
  raw JSON.
- **Portable by default.** An empty connector config means the instance's
  default, so lookups and utilities import anywhere; response connectors on
  multi-client instances are never defaulted.
- **Native steps first.** Upgrades have tightened the code-snippet sandbox
  between versions, so Jinja and native steps are preferred and snippets are
  kept few and plain.
