;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.bench.engine
  "Benchmark of the guard engine's shell parsing and rule evaluation.

   Times `tokenize`, `command-segments` and a full `decide` of the shipped
   rule set (resources/hive_guard/rules/shell_effects.edn) plus the test rule
   corpus, over a corpus of command shapes chosen to expose super-linear
   parsing: short commands, 1/16/64 KB single words, a 64 KB minified-JSON
   heredoc, a 200-segment `&&` chain and a 4-deep nested `sh -c`.

   Each figure is the BEST of several runs, in milliseconds, after a warm-up.

     clojure -J-Xmx1500m -M:test:bench"
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.match :as match]
            [hive-guard.core.rule-corpus :as rule-corpus]
            [hive-guard.preds :as preds]))

(def targets
  "The card's gate: 64 KB single-word tokenize under 20 ms, a full evaluation
   of every corpus case under 50 ms."
  {:tokenize-64k-ms 20.0 :decide-ms 50.0})

(defn- word [n] (apply str (repeat n \a)))

(defn corpus
  "case keyword -> command text."
  []
  {:short    "git commit -am 'fix: thing' && git push origin main"
   :short-ls "ls -la src"
   :short-npm "cd /x && npm test"
   :word-1k  (word 1024)
   :word-16k (word 16384)
   :word-64k (word 65536)
   :json-64k (str "cat > /tmp/x.json <<'EOF'\n"
                  (apply str (take 65536 (cycle "{\"k\":[1,2,\"v w\"],\"o\":{\"a\":true}},")))
                  "\nEOF")
   :chain-200 (str/join " && " (map #(str "echo " % " > /tmp/f" %) (range 200)))
   :nested-4 "sh -c \"bash -c 'zsh -c \\\"dash -c git add -A\\\"'\""})

(defn rules
  "The shipped rule set plus the test rule corpus."
  []
  (into (vec (edn/read-string (slurp (io/resource "hive_guard/rules/shell_effects.edn"))))
        rule-corpus/rules))

(defn- event [cmd]
  {:guard/phase :pre-tool :tool/name "Bash" :tool/input {:command cmd}})

(defn- ms [f]
  (let [t (System/nanoTime)] (f) (/ (- (System/nanoTime) t) 1e6)))

(defn- best [n f]
  (apply min (repeatedly n #(ms f))))

(defn row
  "Best-of timings for one corpus case."
  [rules k cmd]
  (let [n (if (> (count cmd) 10000) 5 20)]
    {:case             k
     :bytes            (count cmd)
     :tokenize         (best n #(match/tokenize cmd))
     :command-segments (best n #(match/command-segments cmd))
     :decide           (best n #(engine/decide rules (event cmd)))}))

(defn run
  "Warm up, then time every corpus case. Returns the rows."
  []
  (preds/register-all! match/register-pred!)
  (let [rs (rules) cs (corpus)]
    (dotimes [_ 3] (doseq [[_ c] cs] (engine/decide rs (event c))))
    (mapv (fn [[k c]] (row rs k c)) cs)))

(defn verdict
  "Which gate targets `rows` meet."
  [rows]
  (let [w64 (first (filter #(= :word-64k (:case %)) rows))]
    {:tokenize-64k-ok? (< (:tokenize w64) (:tokenize-64k-ms targets))
     :decide-ok?       (every? #(< (:decide %) (:decide-ms targets)) rows)}))

(defn mixed-events
  "A fixed corpus of hook events across tools, the shape a session sends:
   mostly non-shell calls (reads, edits, evals, searches) with some shell
   calls between them. Most rules name a shell or git tool, so this is the
   corpus a tool index pays off on."
  []
  (let [ev (fn [tool input] {:guard/phase :pre-tool :guard/harness :claude-code
                             :tool/name tool :tool/input input})
        big (apply str (take 8192 (cycle "(defn f [x] (inc x))\n")))]
    (vec
     (concat
      (repeat 4 (ev "Read" {:file_path "/home/u/p/src/a/core.clj"}))
      (repeat 3 (ev "Edit" {:file_path "/home/u/p/README.md" :old_string "a" :new_string big}))
      (repeat 2 (ev "Grep" {:pattern "defn" :path "/home/u/p/src"}))
      (repeat 2 (ev "mcp__hive__clojure_eval" {:code "(+ 1 2)" :port 7920}))
      (repeat 2 (ev "mcp__hive__memory" {:command "search" :query "guard rule index"}))
      [(ev "Bash" {:command "git status && git diff --stat"})
       (ev "Bash" {:command "ls -la src"})
       (ev "mcp__hive__bash" {:command (str "cat > /tmp/x.txt <<'EOF'\n" big "\nEOF")})]))))

(defn live-sized-rules
  "`rules` replicated `n` times under distinct ids, the size of the live
   memory-axiom rule set (~100 rules) rather than the 13-rule fixture."
  [rules n]
  (vec (for [i (range n) r rules]
         (update r :rule/id #(keyword (namespace %) (str (name %) "-" i))))))

(defn- cpu-ms
  "Thread CPU time, in ms, of calling `f`."
  [f]
  (let [mx (java.lang.management.ManagementFactory/getThreadMXBean)
        t  (.getCurrentThreadCpuTime mx)]
    (f)
    (/ (- (.getCurrentThreadCpuTime mx) t) 1e6)))

(defn mixed-row
  "Deciding every event of `evs` once against `rules`: best-of wall time, and
   mean thread CPU per pass over 1000 passes, both in ms."
  ([label rules] (mixed-row label rules (mixed-events)))
  ([label rules evs]
   (let [all #(doseq [e evs] (engine/decide rules e))]
     (dotimes [_ 200] (all))
     {:case label :rules (count rules) :events (count evs)
      :decide-all (best 200 all)
      :cpu-per-pass (/ (cpu-ms #(dotimes [_ 1000] (all))) 1000.0)})))

(defn -main [& _]
  (let [rows (run)
        rs   (rules)
        x8   (live-sized-rules rs 8)
        shell? #(= "bash" (match/normalize-tool-name (:tool/name %)))
        evs  (mixed-events)]
    (doseq [{:keys [case bytes tokenize command-segments decide]} rows]
      (println (format "%-10s %7d B  tokenize %9.3f ms  command-segments %9.3f ms  decide %9.3f ms"
                       (name case) bytes tokenize command-segments decide)))
    (doseq [[label r e] [[:mixed rs evs] [:mixed-x8 x8 evs]
                         [:x8-shell x8 (filterv shell? evs)]
                         [:x8-other x8 (filterv (complement shell?) evs)]]
            :let [{:keys [rules events decide-all cpu-per-pass]} (mixed-row label r e)]]
      (println (format "%-10s %3d rules %2d events  decide-all %8.3f ms  cpu/pass %8.3f ms"
                       (name label) rules events decide-all cpu-per-pass)))
    (println (verdict rows))
    (shutdown-agents)))
