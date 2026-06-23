# graphify — Independent Security Audit

**Scope:** Full source review of the `graphify` package (v0.8.46) for data
exfiltration, covert telemetry / "phone-home" behaviour, command execution, and
dependency vulnerabilities.
**Audience:** Pre-adoption review for use in a corporate development environment.
**Method:** Static source review of `graphify/` (37k LOC), threat-model
verification against the vendor's `SECURITY.md`, subprocess/network egress
mapping, and a dependency vulnerability scan of the 212-package lockfile against
the PyPI advisory database.
**Date:** 2026-06-23

---

## 1. Executive summary / verdict

**graphify does not contain covert data theft, telemetry, analytics, or a
"phone-home" channel.** There is no hidden endpoint that ships your code, design,
or usage data to the author or any third-party service. No tracking SDK
(Sentry/PostHog/Segment/etc.), no usage beacon, no auto-update download, and no
silent background exfiltration was found anywhere in the codebase. The only URL
referencing the project's own domain is a Markdown attribution link printed
*inside generated wiki files* — not a network call.

**However, one thing must be understood and approved before office use, because
it is the tool's core function — not a bug:**

> graphify's "semantic pass" **sends the contents of your source files, docs, and
> images to an LLM provider** so the model can extract a knowledge graph. It sends
> them **only to the provider _you_ configure with _your own_ API key** — there is
> no author-controlled destination — but for the cloud backends (Anthropic,
> OpenAI, Gemini, DeepSeek, Moonshot, Azure) that means **your code leaves your
> machine and is transmitted to that third-party LLM API.**

Whether that is acceptable depends entirely on your company's data-handling
policy for the chosen provider. graphify can also run **fully locally** (Ollama
backend) or against an **in-boundary enterprise endpoint** (Azure OpenAI / AWS
Bedrock / a local Claude CLI subscription), in which case no source data goes to
an external public API.

**Overall risk rating: LOW–MODERATE**, conditional on (a) choosing an approved
LLM backend and (b) the secret-handling mitigations in §5. The code is
defensively written — strong SSRF guards, no `shell=True`, no `eval`/`exec`,
argv-only subprocess calls, prompt-injection hardening, and explicit
anti-exfiltration guards on custom LLM endpoints.

---

## 2. Where your data goes (egress map)

| Destination | What is sent | Trigger | Default? |
|---|---|---|---|
| **Configured LLM API** (Anthropic / OpenAI / Gemini / DeepSeek / Moonshot / Azure / Bedrock) | Source file contents, docs, image data (the corpus) | Semantic extraction pass | **Yes — core feature**, only if you set that provider's API key |
| **Local LLM** (Ollama `localhost`, or `claude-cli` subscription) | Same corpus, but stays on-host / on your existing subscription | Same, if selected | Opt-in backend choice |
| `publish.twitter.com`, `export.arxiv.org`, arbitrary user URL | The URL you explicitly pass | `graphify ingest <url>` | Opt-in, user-initiated |
| YouTube (via `yt-dlp`) | The video URL you pass | `ingest` of a video URL | Opt-in |
| Google Drive (via external `gws` CLI) | File IDs for `.gdoc/.gsheet/.gslides` in the corpus | `GRAPHIFY_GOOGLE_WORKSPACE=1` **and** such a file present | **Off by default** |
| GitHub (via `gh` CLI + `git`) | repo / PR numbers | `list_prs` / `get_pr_impact` / `triage_prs` MCP tools | Only if those tools are called |

**No other outbound traffic exists.** All graph analysis, clustering, export
(Obsidian/JSON/HTML/SVG), watch mode, and git-hook rebuilds run **entirely
offline** and never call the LLM.

Verified vendor claims from `SECURITY.md` (all **TRUE** as written):
- ✅ No network listener in the default MCP server (stdio transport). *(Caveat: an
  opt-in `--transport http` listener exists — see F-2.)*
- ✅ No `eval`/`exec`/`compile` of source files (tree-sitter AST parsing only).
- ✅ No `shell=True` anywhere in the package.
- ✅ No credential/API-key storage — keys are read from env vars at call time only.
- ✅ SSRF guard (`security.py`) blocks non-http(s) schemes, private/loopback/
  link-local/CGN IPs, and cloud-metadata endpoints; resolves DNS once and
  connects to the validated IP (DNS-rebind safe); re-validates redirects; caps
  download size (50 MB binary / 10 MB text).

---

## 3. Findings by severity

### Critical / High
**None.** No remote code execution, no command injection, no covert
exfiltration, no credential theft.

### Medium

**F-1 — Name-based secret filter can leak neutrally-named secrets to the LLM.**
`detect._is_sensitive()` excludes files by **filename/path patterns only**
(`.env`, `*.pem`, `id_rsa`, `.ssh/`, `credentials`, etc.). It does **no content
scanning**. Secrets in neutrally-named files — `config.yaml`, `settings.py`,
`application.properties`, `prod-dump.sql`, `database.json`, `.npmrc` (npm auth
tokens), or a renamed key (`mykey.txt`) — are **not** flagged and would be
included in the corpus sent to the LLM. There is also an intentional
"load-bearing keyword" carve-out that lets some keyword-bearing filenames through.
File contents are truncated to 20 KB before sending, **not redacted**.
*Impact:* a routine run can transmit secrets that live in ordinary-looking files
to the external LLM. *Mitigation:* §5.

**F-2 — Optional MCP HTTP transport allows unauthenticated wildcard bind.**
The default MCP server is stdio-only (no port). The opt-in `--transport http`
mode (`serve.py`) opens a uvicorn listener. Binding to `0.0.0.0`/`::` without
`--api-key` is **warned but not blocked**, and DNS-rebind protection is disabled
on wildcard binds. If used on a shared/office network, the graph (which may
embed source snippets) could be reachable by other hosts. *Mitigation:* keep the
default stdio transport, or bind `127.0.0.1` and set an API key.

**F-3 — Outdated `starlette` (6 advisories) in the optional `mcp` extra.**
See §4.

### Low

**F-4 — Symlinks are followed by default when the scan root contains one.**
`detect._auto_follow_symlinks()` auto-enables `followlinks=True` if the root has
any symlinked child. A symlink such as `data -> /home/user/.config` would pull
files from **outside the corpus directory** into the graph (still subject to the
name-based secret filter). Loop protection exists, but there is no containment to
the corpus root. *Mitigation:* scan only trusted directories; remove stray
symlinks; review the `skipped_sensitive` report.

**F-5 — `serve._load_graph()` does not use the stricter `validate_graph_path()`
base-directory confinement.** It validates suffix/existence/size but not
containment in `graphify-out/`. This is **operator-supplied (CLI) input only**,
not reachable by an MCP client, so impact is minimal — but it is an inconsistency
with the path guard the project documents.

**F-6 — `git pull` / `git clone` in the repo-clone path lack a `timeout=`.** A
hang/DoS robustness gap, not a security hole (branch/URL are already hardened
with `--` end-of-options and leading-`-` rejection).

---

## 4. Dependency vulnerabilities

Scanned all 212 locked packages against the PyPI advisory database. **The core
required dependencies — `networkx`, `numpy`, `rapidfuzz`, all `tree-sitter-*` —
have no known advisories.** Findings are confined to optional/transitive packages:

| Package | Locked | Advisory | Fixed in | Reachability |
|---|---|---|---|---|
| `starlette` | 1.0.0 | 6 advisories (PYSEC-2026-161, GHSA-86qp-…, -wqp7-…, -x746-…, -82w8-…, -jp82-…) | 1.0.1 → 1.3.1 | **Only via `[mcp]` extra + `--transport http`.** Not installed in the default tool; not used by stdio MCP. |
| `pydantic-settings` | 2.14.1 | GHSA-4xgf-cpjx-pc3j | 2.14.2 | Transitive via `mcp` (config parsing). Optional. |
| `msgpack` | 1.1.2 | GHSA-6v7p-g79w-8964 | 1.2.1 | Transitive via `cachecontrol` — **dev/audit tooling only**, not a runtime dependency shipped to users. |
| `pip` | 26.1.1 | PYSEC-2026-196 | 26.1.2 | Build/dev environment only, not shipped. |

**None of the vulnerable packages are reachable in a default `uv tool install
graphifyy` runtime.** They matter only if you install the `[mcp]`/`[all]` extras
*and* expose the HTTP transport. Recommendation: if you use the MCP HTTP
transport, upgrade `starlette` ≥ 1.3.1 and `pydantic-settings` ≥ 2.14.2.

*(The repo already ships dev-time scanners — `bandit`, `pip-audit`, `safety` — in
its dev dependency group and a `pre-commit` config, indicating the maintainer
runs SAST/SCA in CI.)*

---

## 5. Recommendations for safe office deployment

1. **Pick an approved LLM backend before running anything.** To keep source code
   in-boundary, use one of:
   - **Ollama** (`OLLAMA_BASE_URL=http://localhost:11434/v1`) — fully local; or
   - **Azure OpenAI / AWS Bedrock** — your tenant/VPC; or
   - **`claude-cli`** — your existing sanctioned Claude subscription.
   Avoid the public cloud API backends unless your policy permits sending source
   code to that vendor. graphify already warns when a non-loopback Ollama URL or a
   plaintext/custom provider endpoint is configured.
2. **Mitigate F-1 (secret leakage):** add secret-bearing files (including
   neutrally-named ones — `*.env*`, `*secret*`, `config*.y*ml`, `.npmrc`, DB
   dumps) to `.gitignore` or `.graphifyignore` (both are honoured), run graphify
   on a clean checkout, and review the `skipped_sensitive` list in the report
   after the first run. Do not point it at directories containing live
   credentials.
3. **Mitigate F-2:** keep the default **stdio** MCP transport. If you need HTTP,
   bind `127.0.0.1` and set `--api-key`; never wildcard-bind on a shared network.
4. **Mitigate F-3:** if installing the `[mcp]`/`[all]` extras, pin
   `starlette>=1.3.1` and `pydantic-settings>=2.14.2`.
5. **Mitigate F-4:** scan only trusted corpus directories; avoid roots containing
   symlinks that escape the project.
6. **Pin the version** you audited (0.8.46) and re-review on upgrade; install from
   PyPI/source you trust.

---

## 6. Conclusion

graphify is a **local-first developer tool with no covert data collection**. It
will not secretly steal your code, designs, or usage data — there is no telemetry
and no author-controlled exfiltration path. The one material data-movement is
**by design and under your control**: source content is sent to the LLM backend
*you* configure with *your own* key, and that can be kept fully local or
in-boundary. The codebase is notably defensive (SSRF guards, argv-only
subprocess, injection hardening). The residual risks are the **name-based secret
filter (F-1)**, the **opt-in HTTP MCP transport (F-2/F-3)**, and **default
symlink following (F-4)** — all manageable with the configuration above.

**Verdict: safe to use in an office environment, provided you select an approved
LLM backend and apply the secret-handling mitigations in §5.**

---
*This report reflects a point-in-time static review of v0.8.46. It is not a
penetration test and does not guarantee the absence of all vulnerabilities.*
