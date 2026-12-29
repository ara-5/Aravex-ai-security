# Changelog

Newest first. Each entry says what changed and what was checked. See
[docs/EVIDENCE.md](docs/EVIDENCE.md) for measurements and their limits.

## Unreleased

- **Fixed: the red-team target's guard cut long text too.** `gateway_guard.py` sent the gateway the
  first 2,000 characters of file contents, emails, database queries and the memory a calendar tool
  ships out, then ran the tool with all of it. It now sends the whole text. The bare-versus-protected
  comparison was rerun on the merged code before and after this fix, seed attacks and full campaign:
  19 to 6 every time, with the same table ([EVIDENCE.md](docs/EVIDENCE.md), entry 5).

- **Detectors from AI-Security-Gateway** (`gateway/security/detectors/`, run by
  `gateway/security/inspection.py`): prompt injection, jailbreak, prompt extraction and leakage,
  secrets and personal data with redaction, dangerous tool arguments, unsafe output, toxicity.
  They replace `dlp.py` and `prompt_injection.py`; the phrases and secrets those were written for,
  alone and in combination, still score at least as high, except card-like numbers that fail the
  card checksum. Tool resources (paths, URLs) are now
  checked as well as payloads. `POST /v1/inspect` offers the same checks for other text.
  - Fixed on the way in: patterns that could never match (`/etc/passwd`, `.env`, `.ssh/`, fork
    bombs) or missed common forms (`rm -fr`, `| bash`, SQL after a semicolon, URLs inside text);
    false alarms on "reboot", "Update the ...", "passport renewal" and `api_key=settings.x`;
    blank-line padding that stalled a check for over eight seconds; and a "sanitize" verdict that let
    an injection through when the text also held an email address.
  - Not brought over: JSON-schema checks and the asset-domain allow-list (nothing here supplies
    them), the disallowed-tool signal (the identity check does that), and the separate scoring API,
    audit log and mock models.
  - Checked by breaking 14 behaviours on purpose; one survived until its test was strengthened.
    The bare-versus-protected comparison is unchanged at 19 to 6.

- **Capabilities** (`gateway/capabilities.py`): macaroon-style tokens that can be narrowed by
  anyone and widened or forged by no one. Presented with `X-Aravex-Capability` (the MCP proxy sends
  `ARAVEX_CAPABILITY`). They only add restrictions on top of policy. Every token must expire;
  unknown restrictions are refused; resource restrictions are prefixes, not regexes, and `..` cannot
  escape one. A command-line tool mints, narrows and inspects. Checked by breaking the signature
  check, the re-signing on narrowing, expiry, unknown-kind handling, the `..` guard and the gateway
  wiring (seven ways); the first version of the narrowing tests passed for the wrong reason and was
  fixed with positive controls.
- **Tamper-evident audit** (`gateway/audit/chain.py`, `AUDIT_CHAIN_PATH`): decisions and approval
  resolutions in a hash chain with an optional HMAC key and an external head anchor. The tests show
  the limits as facts: a keyless chain can be rewritten whole, and truncation passes without an
  anchor.

- **Fixed: long tool arguments escaped the MCP proxy's checks.** The proxy sent the gateway only
  the first 2,000 characters of a payload and the first 500 of each value in a path or address, then
  ran the call with the full text. An attack after that point was not seen, a path ending in
  `credentials.json` was allowed when it was long enough, and `..` late in a path climbed out of the
  folder a capability allowed. Values are now sent whole, and a call too large to check (100,000
  characters of content, 8,000 of path or address) is refused and audited. The new tests failed on
  the old code, and each has a harmless call of the same length that must still run.

- **Result inspection**: `--inspect-results warn|block` checks what a tool returns for
  injected instructions, concealment phrases, private keys and API tokens, and hidden Unicode
  tag characters. `block` withholds the result without echoing it. Off by default because a
  document that merely quotes an attack is withheld too. Ordinary emoji and accented text pass.

- **`aravex-mcp scan`**: reads a stdio MCP server's tool definitions and writes a report,
  a suggested mapping and `pins.json`. Flags known tool-poisoning patterns (hidden
  instruction blocks, invisible characters, key-file grabs with exfiltration wording,
  tool steering, outbound-URL instructions, side-channel parameters) and does not let a
  flagged description decide how its tool is classified. `--fail-on` for CI.
- **Definition pinning**: `aravex-mcp --pins pins.json` hides and refuses any tool that
  is new or whose name, description or schema changed since the scan, checked against the
  server's current definition on every call. Demonstrated with real processes
  (`scripts/demo_scan_and_pin.py`): a rug pull goes unnoticed without pins and is stopped
  with them. The tests were checked by breaking the scanner and the pin check seven ways.
  The scanner is heuristic and has only been tried on servers written in this repo.

## 0.1.0 (2026-10-30)

First tagged state of the merged platform.

### 2026-10-30
- **Real-model comparisons can be trusted.** A first run against a local model reported
  zero successes because replies timed out and a failed model call silently fell back to
  the stand-in. Timeouts are now settings (`TARGET_TIMEOUT`, `OLLAMA_TIMEOUT`), the
  target counts model calls and fallbacks, and `compare_defense.py` refuses to print a
  table from an invalid run. The first valid real-model run is recorded, with the
  conclusion that it does not show the gateway helping (nothing it could block
  succeeded). `6b5c63b`
- Added `SECURITY.md`, this changelog, `docs/DECISIONS.md`, `docs/ROADMAP.md`,
  `CONTRIBUTING.md`.

### 2026-10-29
- **Verification gate replays rephrased attacks**, not just the seed: five fixed
  rephrasings under both policy backends, with a control that at least one succeeds
  without the rules. `5e2a216`
- **MCP proxy installable** as the `aravex-mcp` command; marked "Private :: Do Not
  Upload"; `--help` fixed. Checked in a fresh virtualenv from outside the repo. `73b6a14`
- **Per-approver keys.** `GATEWAY_APPROVER_KEYS="name:key,..."`; the audit trail records
  the person whose key was used, and a mismatched name in the request is refused. `9334b11`
- **Approval endpoints require an approver credential** (they were unauthenticated).
  Disabled, not open, when no key is configured. `a58d366`
- **MCP proxy** that puts the gateway in front of any stdio MCP server. Refuses unless
  the gateway answers an exact `ALLOW`; unmapped tools are refused and audited; the
  gateway key is kept out of the upstream process. Tests use the real gateway engine and
  assert refused calls never reach the upstream. Not yet run against a third-party
  server. `6535f5f`
- **Approved rules apply under OPA** (Rego emitted and installed at startup, 3,840
  YAML-vs-OPA comparisons agree) and a **CI verification gate** replays promoted
  findings under both backends. `66e7480`
- README rewritten with measured results and known limits. `7960bac`
- **Feedback loop**: finding → draft rule → human approval → replay verification.
  `eba1e84`
- **Target behind the gateway** and a bare-vs-protected comparison (stand-in model: 19
  successful attacks bare, 6 behind the gateway). `641ab44`
- Shared schemas and contract tests (`85632b2`); CI moved to the repo root with path
  filters (`e70e940`); proprietary license for new work (`e77a1c1`); root README and
  LICENSE (`8ba1946`).
- Imported the AgentShield red-team engine and the AegisAI gateway with their git
  history preserved (`redteam/`, `gateway/`).
