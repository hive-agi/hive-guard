;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.interpreter-reads
  "Paths an interpreter opens for READING, found in the RAW command text.

   Raw text for the same reason `interpreter-writes` reads it: a heredoc body
   reaches the tokenizer as one flattened token, so the token layers of
   `read-targets` never see a `slurp` or an `open(` inside it.

   Ported from hive-knowledge.guard.interpreter-reads (staging 2cd114e). There
   the patterns are regex constructs registered through hive-system.pattern.
   hive-guard core does not depend on hive-system (see deps.edn), so the
   construct path is taken only when the host has hive-system.pattern on the
   classpath, which hive-knowledge always does. Without it, `paths` scans the
   regex literals the constructs replaced; on ASCII input both capture the same
   paths (regal renders :whitespace as the Unicode whitespace set, a superset
   of \\s).")

(def ^:private quote-char [:class \' \"])
(def ^:private quoted-body [:capture [:+ [:not \' \"]]])
(def ^:private dquoted-body [:capture [:+ [:not \"]]])
(def ^:private ws* [:* :whitespace])
(def ^:private ws+ [:+ :whitespace])

(def patterns
  "Pattern id -> construct whose capture group 1 is the path read.

   `open(` counts here only WITHOUT a write mode: an `open(p, 'w')` is a write,
   and `write-targets` already owns it."
  (array-map
   :guard.interpreter-read/slurp
   [:cat "(" ws* "slurp" ws+ "\"" dquoted-body "\""]

   :guard.interpreter-read/open
   [:cat "open" ws* "(" ws* quote-char quoted-body quote-char ws*
    [:? [:cat "," ws* quote-char "r" [:* [:class \b \t \+]] quote-char ws*]] ")"]

   :guard.interpreter-read/read-text
   [:cat quote-char quoted-body quote-char ws* [:? ")"] ws*
    ".read_" [:alt "text" "bytes"] "("]

   :guard.interpreter-read/io-reader
   [:cat "io/reader" ws+ "\"" dquoted-body "\""]))

(def ^:private fallback-regexes
  "The regex literals the constructs replaced, in `patterns` order."
  [#"\(\s*slurp\s+\"([^\"]+)\""
   #"open\s*\(\s*['\"]([^'\"]+)['\"]\s*(?:,\s*['\"]r[bt+]*['\"]\s*)?\)"
   #"['\"]([^'\"]+)['\"]\s*\)?\s*\.read_(?:text|bytes)\("
   #"io/reader\s+\"([^\"]+)\""])

(defn- soft-resolve [sym]
  (try (requiring-resolve sym) (catch Throwable _ nil)))

(def ^:private pattern-scan
  "hive-system.pattern.core/scan when the host provides it, after registering
   every construct; nil otherwise. A construct the registry refuses throws HERE,
   at load, instead of reading as a pattern that never matches."
  (when-let [register! (soft-resolve 'hive-system.pattern.construct.api/register!)]
    (when-let [scan (soft-resolve 'hive-system.pattern.core/scan)]
      (doseq [[id form] patterns]
        (let [result (register! {:pattern/id id} form)]
          (when-not (:ok result)
            (throw (ex-info "interpreter-read pattern refused"
                            {:pattern/id id :result result})))))
      scan)))

(defn via-pattern-subsystem?
  "True when `paths` scans through hive-system.pattern."
  []
  (some? pattern-scan))

(defn paths
  "Capture group 1 of every interpreter-read pattern in `command`, in pattern
   order. Pure; never throws: a scan error yields no paths."
  [command]
  (let [command (or command "")]
    (if pattern-scan
      (mapcat (fn [id]
                (keep (comp first :match/groups)
                      (:ok (pattern-scan id command))))
              (keys patterns))
      (mapcat #(map second (re-seq % command)) fallback-regexes))))
