# Agentic Control Plane: Claude Code Plugin

Checks every Claude Code tool call against your rules before it runs, and logs it. That covers `Bash`, `Read`, `Write`, `Edit`, `WebFetch` and all MCP tools. With `--local` the rules and the log stay on your machine. The default install connects a workspace, and they live there. Your tools and your workflow don't change.

The check runs as a Claude Code hook on your machine. If hooks are switched off (`disableAllHooks`), nothing is checked.

Docs: [install guide + troubleshooting](https://agenticcontrolplane.com/integrations/claude-code) · [which Claude Code tools to deny out of the box](https://agenticcontrolplane.com/blog/which-claude-code-tools-to-deny-out-of-the-box) · [the Tool Surface Index](https://agenticcontrolplane.com/tool-surfaces) (every tool one Claude Code session declares, grouped by blast radius)

## One-command install

```bash
# Free, on-device, no account. Governs Claude Code locally:
curl -sf https://agenticcontrolplane.com/install.sh | bash -s -- --local
```

This installs the plugin plus the on-device engine and activates the hook. Every Claude Code tool call is checked against `~/.acp/policy.json` and logged to `~/.acp/audit.jsonl`. No account, nothing leaves your machine. Restart Claude Code and the hook is active.

Want team policy across everyone's agents, verified identity, and the cost X-ray? Run it **without** `--local` and the installer opens your browser to provision a shared workspace instead:

```bash
curl -sf https://agenticcontrolplane.com/install.sh | bash
```

Already have the plugin? Run `/acp-connect` inside Claude Code to connect.

## How it works

The plugin registers a **PreToolUse hook** that fires before every tool call:

1. The hook sends the tool name and input to the decision engine: on-device (`~/.acp/decide.mjs`) in `--local` mode, or ACP's governance API when connected to a workspace.
2. The engine evaluates the safety floor, scope enforcement, ABAC policies, rate limits, budget caps and content scanning. A connected workspace runs all of them. On-device you get the safety floor plus your `policy.json`.
3. It returns `allow`, `ask` or `deny`.
4. Every call is logged, to `~/.acp/audit.jsonl` on-device or to your workspace's audit trail when connected.

Teammates in a Claude Code agent team are governed as subagents, like Task-spawned subagents, because a teammate is an agent, not the human: their calls get subagent-tier policy and they can't file `/acp` workspace changes.

### If ACP is unreachable

Interactive sessions proceed with a loud `UNGOVERNED` warning, and the floors below still apply. Subagent, background and API sessions stay blocked until the gateway answers. A machine that has never had an answer from ACP (plugin 0.36.0+) is not blocked: every session proceeds with a "not protected yet" notice and a line in `~/.acp/lapse.log` until the first answer arrives, unless you set fail closed as below.

To block interactive calls during an outage too, run `echo closed > ~/.acp/failmode` or set `ACP_FAIL_MODE=closed` (works from plugin 0.30.1). It only tightens: it never opens a blocked tier. Anyone with shell access can delete that file, so it is a setting, not a lock.

When ACP denies or blocks a call, the message starts with one of these prefixes so you can tell the cause at a glance:

- `[ACP] Denied by policy: <reason>`: a rule blocked the call.
- `[ACP] Blocked by the safety floor: ...`: the on-device floor stopped it (the destructive and uninstall floors use similar `[ACP]` prefixes).
- `[ACP] Gateway unreachable (...)`: ACP didn't answer. This is an availability failure, not a judgment about the call.
- `[ACP] Key rejected (HTTP 401/403)`: the key in `~/.acp/credentials` is revoked or invalid.

### Offline floor and local ledger (v0.16.0+)

Whenever the gateway cannot see a call (no key on this machine yet, key present but gateway unreachable, or `--local` mode) the hook still does two things:

1. **Applies the floors.** There is also an uninstall floor that guards ACP's own files. The hardline floor denies catastrophic commands: wiping root or home, formatting disks, fork bombs. The destructive floor asks a human before a force push, destructive SQL handed to a database client, a remote download piped into a shell, or a recursive delete outside the working directory. Everything else follows the outage rules above (interactive proceeds with a warning, unattended stays blocked); in `--local` mode your `policy.json` decides. The floors read what will *execute*, not what appears: a heredoc written to a file or a quoted string never trips them.
2. **Records the call.** In `--local` mode, decisions stay in `~/.acp/audit.jsonl`. Starting with 0.36.17, the hook does not enqueue local decisions. It moves legacy local-policy records out of the upload queue into `~/.acp/private-history-*/local.jsonl`. Update all hook copies before connecting: older versions do not apply this filter. The original queue stays intact until replacement. If migration fails (including a linked queue file), the hook warns and disables queue processing for that invocation. Resolve the warning before using any older hook. A populated `~/.acp/ledger.write-lock` is never taken over automatically: it may belong to another machine or container. If a queue-busy warning persists, stop all hooks and upload workers sharing that directory and verify no writer remains before having the operator move the abandoned lock aside.

In connected mode, calls made while a key is missing or rejected, or while the gateway is unreachable, are queued in `~/.acp/ledger.jsonl` (bounded at 5 MB). These rows include tool, classification, decision, reason, timestamp, session, working directory and up to 500 characters of tool input. They upload in the background once connected. Buffered rows are a record, not a decision: they are never re-evaluated against workspace policy.

An owner or admin can switch the destructive floor off on the Policies page. The hardline floor cannot be configured.

### Approval requests (v0.17.0+)

A safety-floor hold (force-push, destructive SQL, `curl | sh`, a recursive delete outside the project) shows as a prompt in your session if you are the workspace owner or an admin. Say yes and the call runs once. Say no and it doesn't run. A hold from one of your own rules is blocked: approve it on the console or from the email, then retry. Unattended tiers get the block and the link. See the [coverage matrix](https://agenticcontrolplane.com/coverage) for how holds reach you on other harnesses.

### Model-call cost from the transcript (v0.18.0+)

Plain `claude` sends model calls straight to Anthropic, so the hook never sees them on the wire. But every hook payload names the session transcript, and the transcript records each model turn's usage (model, input, cache-read, cache-write and output tokens). On each PostToolUse the hook reads the turns that arrived since its last report (a per-transcript byte offset in `~/.acp/transcript-offsets.json`, at most 2 MB read and 50 turns per call) and sends them as `model_usage` on the tool-output call it already makes. The gateway prices them at list rates and labels the rows as hook-reported, API-rate equivalents: what those tokens would cost through the API, never a charge. No launcher, no proxy, no change to how you start Claude Code. A missing, unreadable or malformed transcript reports nothing and never touches the call.

### Plain-launch notice (v0.19.0+)

The hook sees every tool call whether you start `claude` or `claude-acp`, and prices model calls from the transcript either way. Under plain `claude` it cannot policy-check the model calls themselves. Only `claude-acp` (`~/.acp/bin/claude-acp`, written by the installer) routes them through the ACP proxy, where model routing runs, where redaction applies to every tool result in the model request, and where cost is metered rather than estimated.

Under either launch, the hook itself can remove personal data from some tool results before they enter the conversation. This works on Claude Code only, when the workspace has personal data removal on, for response shapes tested against real Claude Code: Bash output, Read of a text file, MCP text content, and (v0.32.0+) WebFetch and WebSearch results. WebFetch and WebSearch do their own model call on the raw page or search before the hook runs, so for those two the hook keeps personal data out of your conversation, not out of that earlier call.

The hook applies the gateway's rewrite only when its shape matches the original exactly and the gateway reports it applied. When the gateway answers but can't apply a rewrite, the original output passes through and the terminal line says the data was detected, not removed. When the gateway times out or errors, or the output is over 200 KB, the original output passes through unchanged and no terminal line is printed. Other tool results (Grep, Glob, images, PDFs, subagent output) are not rewritten by the hook; under plain `claude` they reach the model unchanged.

Under plain `claude`, the first allowed call of each session says model calls are not policy-checked, once. Its "tool-result redaction" means the proxy's redaction of the model request, not the hook's rewrite above:

```
[ACP] Tool calls in this session are checked and logged, and model-call cost is estimated from the session transcript (API-rate equivalent, not a metered charge). Model calls are not policy-checked: plain `claude` sends them straight to the provider, so tool-result redaction and model routing are off. For those, launch with `claude-acp` (~/.acp/bin/claude-acp). Shown once per session.
```

A harness whose hook payload carries no transcript (so nothing is priced) gets a plainer form of the notice. The notice rides an allow, never a deny or an ask. A session started by the launcher (which exports `ACP_KEY`) or with `ANTHROPIC_BASE_URL` already at the ACP proxy never sees it, and local mode never shows it. Once per session is enforced with a marker under `~/.acp/session-notices/` (pruned after 7 days, capped at 200).

### Commands

Type `/acp-status`, `/acp-enforce`, `/acp-audit`, `/acp-allow <tool>`, `/acp-ask <tool>`, `/acp-deny <tool>`, `/acp-judge <tool>`, `/acp-apply <proposal>` or `/acp-apply context-guard` in the terminal to check or change how your workspace is governed without leaving the session. `/acp-status` also lists suggestions from your own usage and every approval waiting on someone, each with its link. `/acp-why` explains the last call ACP held in this session, locally, with no network call. `/acp-notify always|delayed|off` chooses your own approval emails: every held call, only ones still unanswered after about 5 minutes, or none. Held calls still wait for you either way, and this changes only your emails, not the workspace. `/acp-pii on|off` (v0.33.0+) turns personal data removal on or off for the workspace; `/acp-pii status` (or bare `/acp-pii`) shows whether it is on and any overrides, without filing anything. `/acp-status` shows the same state in one line.

The hook files exactly what you typed and prints a link back. Nothing changes until you open it and tap Confirm, so a stray or injected command can't move policy on its own. A confirmed change applies to the whole workspace, the same as making it in the console. If you're not an admin, your request is filed for one to review.

### Context guard (v0.15.0+, off by default)

Whole-file reads are the cheapest thing an agent does and the most expensive thing it puts into a frontier model's context. The hook sizes a read **before** it happens (`Read`, offset and limit aware, and `cat` / `head` / `tail` / `less` / `more` / `bat`) and sends the line and byte count to the gateway (or the local engine) as `tool_context`. Targeted reads always pass: offset/limit, `head -n 20`, pipes (`cat f | grep x`), redirects, byte ranges, `tail -f`.

The policy block lives on the governance doc (console, Policies, Context guard) or in `~/.acp/policy.json` for local mode:

```json
"contextGuard": { "maxLines": 350, "mode": "shadow", "action": "deny" }
```

- `shadow`: allow, but every audit row for a read over the ceiling carries `contextGuard.estTokens`, what it would have put into context. Watch this ledger first.
- `enforce`: deny (or `ask`) with a reason that names the sanctioned path: read the section you need, grep for the symbol, or hand the read to a subagent so it stays out of this context.
- No `tool_context` (older hook, unreadable file): not guarded, never a lapse. The tool surfaces its own error for a missing file.

The ledger counts tokens the frontier model never saw. It does not count what the agent did instead, so read it next to run cost before enforcing.

### Scoped GitHub tokens (v0.5.0+, opt-in)

When your workspace has **scoped tokens** enabled (`policies.scopedTokensEnabled: true` in your tenant config), the plugin recognizes calls to known vendors, currently `gh`, `curl api.github.com`, and `git push https://github.com/…`, and:

1. Requests a short-lived ACP-issued scoped token bound to your stored OAuth credential for that vendor.
2. Injects the token into the call as `GH_TOKEN=…` so the existing CLI keeps working with no setup change.
3. Keeps your local PAT out of the agent's hands. ACP brokers the credential and audits every issuance and use.

If you haven't connected the vendor yet, the plugin emits a deny with a connect URL inline so you can complete OAuth in your browser without leaving Claude Code.

If your workspace doesn't have scoped tokens enabled, the plugin behaves exactly as v0.4.0 did and your existing local credentials work unchanged.

Other vendors (Slack, Salesforce, Notion, etc.) ship in later releases. Watch this repo's [releases](https://github.com/agentic-control-plane/claude-code-acp-plugin/releases) or ask in [issues](https://github.com/agentic-control-plane/claude-code-acp-plugin/issues).

## Console

After setup, your dashboard is at:

- **Logs**: `https://cloud.agenticcontrolplane.com/logs`
- **Policies**: `https://cloud.agenticcontrolplane.com/policies`
- **Limits**: `https://cloud.agenticcontrolplane.com/limits`

## Managed rollouts (enterprise)

Pushing this hook to every seat from an admin console or MDM? The hook config
carries no secret: each person enrolls once (their own key lands in
`~/.acp/credentials`), so every call is attributed to a person. Set
`ACP_REQUIRE_ENROLLMENT=1` in the managed hook command or managed `env` and an
unenrolled machine **blocks** each call with the enrollment step instead of
running it ungoverned with a warning. That is the only thing the flag changes.
Per-harness recipes: https://agenticcontrolplane.com/docs/enterprise

## Self-check (v0.36.6+)

```bash
node bin/govern.mjs --self-check
```

Checks that this copy of the hook and the `decide.mjs` beside it load and give the expected verdicts on a fixed set of calls: one the hardline floor denies, one the destructive floor asks about, one uninstall attempt and one harmless read. The calls are judged, never run. It makes no network request, ignores your key and any installed `~/.acp/decide.mjs`, and writes only to a temp directory it removes. It prints one line with the hook version and the number of checks passed and exits 0, or names each failed check and exits 1. Copies older than 0.36.6 don't know the flag and can exit 0 without checking anything, so look for the `self-check passed` line as well as the exit code.

## Updater (not switched on yet)

`bin/acp-updater.mjs` is included in this repository but is not switched on: it trusts no signing key, so `--auto-run` changes nothing and `--status` says updates are not set up. The rest of this section describes how it works with a trusted key.

From v0.36.11 the hook of a standalone install can start it in the background. When `~/.acp/acp-updater.mjs` (a copy of `bin/acp-updater.mjs`) and `~/.acp/update.json` both exist, and the settings file does not say `"auto": false`, the hook runs `acp-updater.mjs --auto-run` with Node at most once every 24 hours, or every hour while ACP's answers name a newer version. It starts it as the hook exits, after the verdict is written, and never waits for it. The time of the last start is in `~/.acp/.update-check`. Nothing is started when `CI` is set, or by the copy Claude Code runs from its plugin directory, which Claude Code updates itself. After an update, an automatic return to the previous version or a failed check, the next new session shows one line, for example `[ACP] updated 0.36.5 to 0.37.0`; if several happened since, it shows the newest.

No installer places `~/.acp/acp-updater.mjs` yet, so on existing installs nothing is started. The hook never starts `~/.acp/bin/acp-update`, the command you run yourself: on existing installs that is a script that downloads and runs the installer without checking a signature. An install that places the updater should put `lib/acp-net.mjs` beside it as `~/.acp/acp-net.mjs`, or the updater does not use the proxy saved in `~/.acp/network.json`. The hook reads only `"auto"` in the `update.json` in your home directory: a `pin`, and a machine-wide `"auto": false` (below), are applied by the updater after it has started.

```bash
node bin/acp-updater.mjs --status              # installed and listed version, auto, pin, last result
node bin/acp-updater.mjs --auto-run            # check the release list and switch if due
node bin/acp-updater.mjs --auto on|off         # turn automatic updates on or off
node bin/acp-updater.mjs --pin <version>|none  # hold the installed version / release the hold
node bin/acp-updater.mjs --rollback            # put back the pair kept from before the last switch
```

Updates the installed hook and engine (`~/.acp/govern.mjs` and `~/.acp/decide.mjs`) from a signed release list.

`--auto-run` fetches `https://agenticcontrolplane.com/releases/manifest.json` and its `.sig` (through your proxy and company certificate, as below), checks the Ed25519 signature against the keys built into the file, and refuses a list that is past its `expires` time by this machine's clock, or older than one it has already accepted. It downloads the two files into a new directory under `~/.acp/versions/`, compares each sha256 with the list, and runs the new hook's self-check there. Only then does it switch, engine first and hook second, keeping the replaced pair in `~/.acp/versions/previous/`. It runs the self-check again on the installed files and puts the previous pair back if that fails; the pair kept before that attempt stays the kept one. Any failed check, or no network, leaves you on the version you had; the reason is one line in `~/.acp/update.log`, and the exit code is 0. The address and the keys cannot be changed by an environment variable. The updater reads no key or token, sends only GET requests, and edits no harness configuration.

The release list can pause a rollout, release a version to a percentage of machines (each machine picks its own random bucket once, in `~/.acp/update-state.json`), and revoke a version: a machine on a revoked version goes back to its kept previous version, or on to the listed one if that passes the checks. While the list is paused no machine switches at all, a machine on a revoked version included. If the check after a switch only runs out of time, the previous pair is put back and the version is tried again on later runs, three times in all.

Settings live in `~/.acp/update.json`: `{ "auto": false }` or `{ "pin": "<version>" }` stops `--auto-run` from switching, and `{ "channel": "canary" }` takes the canary channel, which ignores the percentage. A machine-wide file (`/etc/acp/update.json`, or `%ProgramData%\acp\update.json` on Windows) is read too and wins where both set the same key; when it is what stops a run, the line in `update.log` names it, and `--status` shows which file each setting comes from. The updater trusts that file as it finds it. `/etc/acp` needs root, but on Windows any standard user can create a folder under `%ProgramData%`, so on a shared Windows machine an administrator should create `%ProgramData%\acp` and remove write access for ordinary users; otherwise one user can turn updates off for everyone. After `--rollback`, automatic updates do not return to the version you left; a later version is still taken, so use `--pin` to stay put.

### Hook loader

`bin/govern-loader.mjs` is the hook entry for a standalone install (the Claude Code plugin keeps calling `bin/govern.mjs` directly). It is a small file that does not change between releases. It runs the `govern.mjs` beside it in the same process, so stdin, stdout, stderr and the exit code are the hook's own.

If that file is empty, does not parse or throws before it has written an answer, the loader runs the kept hook in `~/.acp/versions/previous/govern.mjs` for the same call, so the call is still checked. The hook does its work as it loads, so this covers a fault that only shows once the call has been read; the kept hook then sees a call the failed one had begun on, and anything that one had already sent (an audit record, say) can be sent a second time. The kept hook uses the installed engine (`~/.acp/decide.mjs`) when that one loads, and the engine kept beside it otherwise. The loader adds one `loader_fallback` line with both versions to `~/.acp/update.log` and writes `~/.acp/loader-skip.json`; while that file names a version, `--auto-run` does not switch to it (`held` in the log, and `--status` shows it as held back), unless the installed version is revoked and that version is the way off it. Delete the file to let the updater take that version again. When the updater moves off a version the loader marked, the pair it keeps is the one kept before, not the marked one. The version of a hook file that no longer carries one (an empty file) is the one the updater last recorded in `~/.acp/update-state.json`; on a machine where the updater has never run there is none, the line reads `from=-`, and no version is held back. That record is only as fresh as the last `--auto-run` that read a release list: if the hook was replaced by hand since, or automatic updates are off or pinned, it can name an earlier version, and that is the one held back until the file is deleted. The log and the messages name the kind of error only, not its text.

In two cases nothing can check the call, and it is treated like an outage: the kept hook cannot be loaded either, or the release list has revoked the kept version (the updater records that, and the loader does not run a revoked hook, which could answer "allow" where no hook at all leaves the harness's own prompt in place). An attended call then proceeds with an `UNGOVERNED` message and a line in `~/.acp/lapse.log`, an unattended call (subagent, headless, CI) is blocked, and `ACP_FAIL_MODE=closed` or `~/.acp/failmode` blocks the attended call too. Unlike the hook's own outage path, the loader cannot run the offline floors, because they live in the hook that did not load. It never answers "allow" itself, so the harness's own permission prompt still applies. A hook that throws after it has written to stdout is not run a second time and nothing is added to its output: the call ends with exit 1, as it does without the loader, and no marker is written. With arguments (`--self-check`, `--flush`) the loader runs the installed hook only: when that cannot be loaded it exits 1 and does not run the kept hook in its place. It uses no network and reads no key.

## Pause / disable

```bash
# Pause (keep credentials). The floors still apply and calls are
# recorded to ~/.acp/ledger.jsonl, and nothing reaches your workspace
# until you resume (the buffered ledger uploads then).
mv ~/.acp/credentials ~/.acp/credentials.paused

# Resume
mv ~/.acp/credentials.paused ~/.acp/credentials

# Fully remove
rm -rf ~/.acp
claude plugin disable agentic-control-plane
```

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. It reads `HTTPS_PROXY` (and `NO_PROXY`) first, then the proxy the installer saved in `~/.acp/network.json`. If your company inspects HTTPS with its own certificate, set `NODE_EXTRA_CA_CERTS` to that certificate file, or let the installer save it. With none of these set, nothing changes.

## Support

- Site: https://agenticcontrolplane.com
- Issues: https://github.com/agentic-control-plane/claude-code-acp-plugin/issues
- Email: support@agenticcontrolplane.com
