<img src="doc/art/guard-banner.png" width="100%" alt="hive-guard: a honeycomb shield that lets some arrows through and stops the others">

# hive-guard

<!-- hive-badges -->

[![Clojars Project](https://img.shields.io/clojars/v/io.github.hive-agi/hive-guard.svg)](https://clojars.org/io.github.hive-agi/hive-guard)
[![cljdoc](https://cljdoc.org/badge/io.github.hive-agi/hive-guard)](https://cljdoc.org/d/io.github.hive-agi/hive-guard/CURRENT)
[![CI](https://github.com/hive-agi/hive-guard/actions/workflows/staging-gate.yml/badge.svg)](https://github.com/hive-agi/hive-guard/actions/workflows/staging-gate.yml)
[![License: MIT + No Capture License 1.1](https://img.shields.io/badge/License-MITNC--1.1-blue.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

<!-- /hive-badges -->

Vendor **guard projections** — one `IGuardProjection` per agent harness that has
no repo of its own.

The guard subsystem splits three ways (`hive-spi.guard.ports`):

| Port | Question | Lives in |
|---|---|---|
| `IGuardRuleSource` | where do rules come from | hive-knowledge (hive memory axioms) |
| `IGuard` | what is the verdict | here (`hive-guard.core.engine`) |
| `IGuardProjection` | **how does THIS harness say it** | here, and in each harness's own repo |

The engine (`hive-guard.core.*`: engine, match, registry, examples, source,
caller, and the secrets and size predicates) depends on no host. A host plugs
in through `hive-guard.core.match/register-pred!` (predicates),
`register-segment-expander!` (segments) and `hive-guard.core.registry/register!`
(projections). hive-knowledge is one such host: it supplies the memory rule
source, the agent and branch enrichers and the `hive.guard` addon.

Rules are authored once as data in hive memory, evaluated once by one engine,
and every harness is a projection that translates at the edge. **Adding a vendor
adds a projection and changes no rule.**

## Install

```clojure
io.github.hive-agi/hive-guard {:mvn/version "0.2.1"}
```

## What this addon ships

| harness-id | harness | seam | deny channel |
|---|---|---|---|
| `:antigravity` | agy (Antigravity CLI) | a plugin: `~/.gemini/config/plugins/hive-guard/` | `PreToolUse` `decision: deny`; `Stop` `decision: continue` |
| `:codex` | codex-cli | `~/.codex/hooks.json` | `hookSpecificOutput.permissionDecision` |
| `:dirge` | dirge | `~/.config/dirge/config.json` `hooks` (returned as data, merged by hand) | `hookSpecificOutput.permissionDecision` |
| `:kimi` | kimi-code | `~/.kimi-code/config.toml` `[[hooks]]` | **exit 2 + stderr** |
| `:opencode` | opencode | JS plugin, `@opencode-ai/plugin` | an error thrown from `tool.execute.before` |

`:claude-code` is **not** here — hive-claude owns it, because a harness with its
own repo owns its own projection.

## Rules are written in one dialect

Guard rules name Claude Code's tools and argument keys (`Edit` + `:file_path`).
Each projection restates its vendor's calls in that dialect on decode, adding
keys and never removing the vendor's own (`hive-guard.dialect`):

| harness | vendor shape | restated as |
|---|---|---|
| kimi-code 2.0 | `Edit`/`Write`/`Read` with `:path` | `:file_path` added |
| opencode 1.18 | camelCase args (`filePath`, `oldString`) | snake_case twin added |
| codex 0.155 | `apply_patch` with the patch under `:command` | one `Write`/`Edit` per file; a multi-file patch is judged per file and the first deny wins |
| agy 1.5 | `run_command`/`read_file`/`edit_file`/`call_mcp_tool` with `Path`, `CommandLine`, … | `Bash`/`Read`/`Edit`/`mcp__<server>__<tool>` with `:file_path`, `:command`; a hunk list becomes `MultiEdit` |
| dirge | already Claude's dialect: dirge restates its calls and splits `apply_patch` per file before the hook runs | nothing to add |

## How it links to hive-knowledge

PULL, not push. This addon's `hooks` map publishes each projection as inert data
under `(gp/projection-ext-key <harness>)`; the host files those keys in its
extension registry, and the `hive.guard` addon in hive-knowledge sweeps that key
namespace and adopts what it finds.

Neither addon has to mount first, and this library never requires the host.

## The generated hooks carry no rules

Every projection's `render-config` emits **transport**: it forwards the vendor
payload to the live `:guard/decide` seam over the hive-mcp nREPL socket and
writes back what that answers. The rule set shapes only which hook events get
registered.

An edit to the hive memory entry that states a rule changes what fires. Nothing
is regenerated.

`render-config` computes content and **writes nothing** — a generated hook is
reviewable before it can deny anything.

## Fail-open, loudly

Every way the round-trip can fail — no JVM, no seam, a throwing seam, an
unreadable reply — allows the call and says so on stderr. A guard that cannot
answer must not hold a tool call, and an allow-because-unreachable must never be
silent.

## License

[MIT + No Capture License 1.1](LICENSE) (`LicenseRef-MITNC-1.1`). Source-available,
not OSI open source.

## Shell-shape predicates live in hive-guard-shapes

`hive-guard.preds` registers only the predicates that need no shell parser:
`:pred/shell-unbounded-background`, `:pred/shell-long-foreground` and
`:pred/carto-creates-path`. The parsed-shell and command-group predicates
(`:pred/shell-in-group`, `:pred/shell-inline-timeout-foreground`,
`:pred/shell-poll-loop-foreground`, `:pred/shell-scratch-python`) and their
rules ship in a separate addon, hive-guard-shapes, which is not public. It
registers them under the same keywords. Without it those rules do not load and
everything else works. This library depends on neither hive-shape-bash nor
hive-logic.
