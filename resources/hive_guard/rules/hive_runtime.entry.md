# The shared Hive runtime belongs to the operator (port 7910 and its launcher)

Operator directive 20261128195702-27d3ef2d, which SUPERSEDES the earlier
"an agent may restart hive-mcp on its own" permission. The prose is already in
the workspace AGENTS.md; this entry is its executable projection, so the policy
that currently lives only as standing instructions now has a machine check.

## Why a rule and not code

The engine already enforces this shape. `:pred/argv-match` tokenizes with shell
quoting in mind and matches only in HEAD position, so a command can be judged
without denying a mention of it. No new predicate, no new branch, no
`register-pred!` call: one memory rule, reviewable as data.

## The historical operator form, and the one text arm

The operator ran the launcher as `HIVE_ANSATZ=0 hive-mcp ...`. That form is
invisible to every `argv-match?` arm, because `argv-match?` compares a segment's
FIRST token against the head and never strips a leading `NAME=value`. So
`HIVE_ANSATZ=0 hive-mcp --help` was ALLOWED by the first version of this rule.

It is covered by exactly one anchored `:pred/input-kv-re` arm: start of string,
or after a REAL separator (`;` `&` `|` `(` newline), a run of assignments, then
the launcher. A QUOTE is deliberately NOT a valid predecessor, which is what
keeps `echo 'HIVE_ANSATZ=0 hive-mcp --help'` and
`printf '%s' 'HIVE_ANSATZ=0 hive-mcp'` passing. It fires on the direct form and
on a `&&`-chained form; it does not fire on an unrelated env-prefixed command
(`HIVE_ANSATZ=0 make test`, `FOO=1 nc -z 127.0.0.1 7910`).

## What it refuses

- the `hive-mcp` launcher in any flag spelling, bare or absolute path, because
  it performs setup even when passed `--help` — including the historical
  assignment-prefixed form above;
- `systemctl` / `service` / `supervisorctl` `restart|stop|kill|start|reload|
  try-restart|force-reload|mask|disable|isolate` on hive-mcp, directly or
  behind `sudo` / `doas`;
- eviction of the listener: `fuser -k` naming 7910, `ss -K` on `:7910`, a
  `kill` whose target is a `$(...)`/backtick 7910 substitution, and
  `pkill`/`killall` of the shared process.

## What it allows, deliberately

Read-only readiness is never touched: `nc -z 127.0.0.1 7910`, `curl` against
7910, `ss -ltnp`, `lsof -i :7910`, `systemctl status`, `journalctl`, `ps aux |
grep`, `which`, and a quoted MENTION (`echo 'systemctl restart hive-mcp'`,
`git log -- hive-mcp`). So is the sanctioned isolated instance: a distinct port
(`fuser -k 7963/tcp`, `nc -z 127.0.0.1 7963`), a PID the caller recorded
(`kill 4123456`), a `pkill -f` scoped to the caller's own absolute worktree
path, and `git worktree remove` of that path.

## Proof

22 `:fires` and 32 `:passes` examples, run through the repo's own oracle and
nothing else: pure `hive-guard.core.examples/audit` over the rule value, which
also folds the shared benign over-reach corpus and the input-emptied mutation
check. Focused suite green (6 tests, 86 assertions); the entry drift gate is
green (4 tests); full repo suite green (407 tests, 3397 assertions, 0 failures).
The protected command strings are inert data throughout: no shell ran, no
process was signalled, no port was probed by any test.

Two defects were caught by executing the proof, not by reading it: an earlier
`kill` arm regex (`.*\$\\(.*`, an unclosed group) failed the WHOLE rule CLOSED
and denied `kill 4123456`; it is now `.*[$][(].*`, which needs no backslash and
cannot be mis-escaped through EDN. And the assignment-prefix gap above, which
is why the anchored arm exists.

## Stated limits (fail-open, not covered)

- `bash -c 'FOO=1 hive-mcp --help'`: a NESTED payload whose command is itself
  env-prefixed is NOT caught. `nested-segments` re-tokenizes the payload but
  compares the payload's FIRST token, which is the assignment. The direct form
  is caught; the nested one is not, and the anchored arm cannot close it
  without also firing on a quoted mention.
- `$VAR` / `$(...)` assembled commands, `eval`, a shell function, or a script
  FILE the segment only names (`bash deploy.sh`): the tokenizer expands none of
  them and this rule registers no segment expander.
- `ssh host systemctl restart hive-mcp` (the payload is not a local segment) and
  a tmux `send-keys` route to the launcher.
- wrappers beyond sudo/doas: `xargs`, `nohup`, `watch`, `nice`, `ionice`.
- `bash -c '...'` payloads ARE otherwise followed (nested segments), which is
  why the nested `systemctl` example fires.

Closing any of those needs a segment expander for the wrapper or script (a host
seam) or a parsed-shell predicate in hive-guard-shapes. A half-right rule would
deny legitimate reads of a port number, which is worse than a documented gap.

```guard-rule
[{:rule/id      :guard/no-shared-hive-runtime-mutation
  :rule/phases  #{:pre-tool}
  :rule/match   {:match/tool ["Bash" "bash" "mcp__hive__bash" "mcp__emacs__bash"]
                 :match/input-pattern "(?i)hive-mcp|7910|systemctl|\\bservice\\b|supervisorctl|fuser|\\bss\\b|pkill|killall|\\bkill\\b"
                 :match/pred :pred/or
                 :match/or
                 [{:match/pred :pred/argv-match
                   :match/argv ["hive-mcp"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["hive-mcp" "(?s).*"]}
                  {:match/pred :pred/input-kv-re
                   :match/input-kv-re
                   {:command "(?s).*(?:^|[;&|(\\n])\\s*(?:[A-Za-z_][A-Za-z0-9_]*=[^\\s;&|]*\\s+)+hive-mcp(?:\\s.*)?"}}
                  {:match/pred :pred/argv-match
                   :match/argv ["systemctl" "(?s).*hive-mcp.*"
                                "(?s).*(?i:restart|stop|kill|start|reload|try-restart|force-reload|mask|disable|isolate)"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["service" "(?s).*hive-mcp.*"
                                "(?s).*(?i:restart|stop|kill|start|reload)"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["supervisorctl" "(?s).*hive.*"
                                "(?s).*(?i:restart|stop|start|kill)"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["sudo" "(?s).*hive-mcp.*"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["sudo" "systemctl" "(?s).*hive-mcp.*"
                                "(?s).*(?i:restart|stop|kill|start|reload|try-restart|force-reload|mask|disable|isolate)"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["doas" "systemctl" "(?s).*hive-mcp.*"
                                "(?s).*(?i:restart|stop|kill|start|reload|try-restart|force-reload|mask|disable|isolate)"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["fuser" "(?s).*7910.*" "(?s).*[kK].*"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["ss" "(?s)^-[A-Za-z]*K[A-Za-z]*$" "(?s).*:7910.*"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["kill" "(?s).*[$][(].*" "(?s).*7910.*"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["killall" "(?s).*hive.*"]}
                  {:match/pred :pred/argv-match
                   :match/argv ["pkill" "(?s).*hive-mcp.*"]}]}
  :rule/verdict :deny
  :rule/reason  "that command mutates the SHARED Hive runtime: it runs the hive-mcp launcher (which performs setup even with --help), restarts or stops the hive-mcp service, or tears down the listener on port 7910. That process and its port belong to the operator; agents read them and never signal, evict, replace or reinitialize them. A refused connection or an expired poll is a reason to notify the operator and WAIT, not to act on the runtime. Read-only is always fine: `nc -z 127.0.0.1 7910`, `curl -s 127.0.0.1:7910/`, `ss -ltnp`, `lsof -i :7910`, `journalctl -u hive-mcp`, `systemctl status hive-mcp`. For a test that needs a live Hive, use a worktree and a verified free port other than 7910, then tear down only that instance (`fuser -k <your-port>/tcp`, `kill <your-pid>`, or `git worktree remove <your-path>`), all of which this rule allows."
  :rule/examples
  {:fires
   [{:tool/name "Bash" :tool/input {:command "hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "hive-mcp --help"}}
    {:tool/name "mcp__hive__bash" :tool/input {:command "hive-mcp --help"}}
    {:tool/name "Bash" :tool/input {:command "/home/alice/.local/bin/blw/hive-mcp --help"}}
    {:tool/name "Bash" :tool/input {:command "cd /home/alice/PP/hive && hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "systemctl --user restart hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "systemctl stop hive-mcp.service"}}
    {:tool/name "Bash" :tool/input {:command "systemctl restart hive-mcp.service"}}
    {:tool/name "Bash" :tool/input {:command "sudo systemctl restart hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "systemctl kill hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "service hive-mcp restart"}}
    {:tool/name "Bash" :tool/input {:command "fuser -k 7910/tcp"}}
    {:tool/name "Bash" :tool/input {:command "fuser -k -n tcp 7910"}}
    {:tool/name "Bash" :tool/input {:command "ss -K dst :7910"}}
    {:tool/name "Bash" :tool/input {:command "kill -9 $(fuser -n tcp 7910 2>/dev/null)"}}
    {:tool/name "mcp__hive__bash" :tool/input {:command "pkill -f hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "killall hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "bash -c 'systemctl --user restart hive-mcp'"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 hive-mcp --help"}}
    {:tool/name "Bash" :tool/input {:command "FOO=1 BAR=2 hive-mcp --help"}}
    {:tool/name "Bash" :tool/input {:command "cd /home/alice/PP/hive && HIVE_ANSATZ=0 hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 hive-mcp"}}]
   :passes
   [{:tool/name "Bash" :tool/input {:command "nc -z 127.0.0.1 7910"}}
    {:tool/name "Bash" :tool/input {:command "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7910/"}}
    {:tool/name "Bash" :tool/input {:command "ss -ltnp"}}
    {:tool/name "Bash" :tool/input {:command "ss -ltnp | grep 7910"}}
    {:tool/name "Bash" :tool/input {:command "lsof -i :7910"}}
    {:tool/name "Bash" :tool/input {:command "systemctl --user status hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "journalctl --user -u hive-mcp -n 50"}}
    {:tool/name "Bash" :tool/input {:command "ps aux | grep hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "which hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "cat /home/alice/.local/bin/blw/hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "echo 'systemctl restart hive-mcp'"}}
    {:tool/name "Bash" :tool/input {:command "echo 'HIVE_ANSATZ=0 hive-mcp --help'"}}
    {:tool/name "Bash" :tool/input {:command "printf '%s\\n' 'HIVE_ANSATZ=0 hive-mcp'"}}
    {:tool/name "Bash" :tool/input {:command "grep -rn 'HIVE_ANSATZ=0 hive-mcp' docs"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 make test"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 ls -la"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 clojure -M:nrepl"}}
    {:tool/name "Bash" :tool/input {:command "FOO=1 nc -z 127.0.0.1 7910"}}
    {:tool/name "Bash" :tool/input {:command "HIVE_ANSATZ=0 systemctl --user status hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "git log --oneline -- hive-mcp"}}
    {:tool/name "Bash" :tool/input {:command "grep -rn hive-mcp README.md"}}
    {:tool/name "Bash" :tool/input {:command "for p in 7960 7961 7962; do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && echo BUSY || echo free; done"}}
    {:tool/name "Bash" :tool/input {:command "fuser -k 7963/tcp"}}
    {:tool/name "Bash" :tool/input {:command "kill 4123456"}}
    {:tool/name "Bash" :tool/input {:command "pkill -f /home/alice/PP/hive/.worktrees/guard-hive-runtime"}}
    {:tool/name "Bash" :tool/input {:command "git worktree remove /home/alice/PP/hive/.worktrees/guard-hive-runtime"}}
    {:tool/name "Bash" :tool/input {:command "nc -z 127.0.0.1 7963"}}
    {:tool/name "Bash" :tool/input {:command "systemctl restart nginx"}}
    {:tool/name "Bash" :tool/input {:command "ls -la"}}
    {:tool/name "Bash" :tool/input {:command "git status"}}
    {:tool/name "mcp__hive__bash" :tool/input {:command "clojure -M:test"}}
    {:tool/name "mcp__hive__git" :tool/input {:command "commit" :message "note: hive-mcp restart policy"}}]}}]
```
