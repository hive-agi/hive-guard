(ns hive-guard.parity-test
  "The native/hive parity audit, and the effect rules it guards.

   The engine is a PORT here: `reference-fires?` is a stub matcher implementing
   the match-spec keys these rules use (`:match/tool`, `:match/tool-pattern`,
   `:match/input-pattern`, `:match/pred` through `hive-guard.preds/predicates`),
   with the engine's tool-name normalization. No engine concretion is loaded or
   redefined."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.parity :as parity]
            [hive-guard.preds :as preds]
            [hive-guard.shell :as shell]))

;;; ---------------------------------------------------------------------------
;;; The stub matcher (the port's test double)

(defn- normalize [n]
  (when-let [s (some-> n name str/trim not-empty)]
    (let [i (str/last-index-of s "__")]
      (str/lower-case (if i (subs s (+ i 2)) s)))))

(defn reference-fires? [rule example]
  (let [{:match/keys [tool tool-pattern input-pattern pred] :as spec} (:rule/match rule)
        tn (:tool/name example)]
    (and (or (nil? tool)
             (contains? (into #{} (map normalize) (if (coll? tool) tool [tool])) (normalize tn)))
         (or (nil? tool-pattern)
             (let [re (re-pattern tool-pattern)]
               (boolean (or (re-find re (str tn)) (some->> (normalize tn) (re-find re))))))
         (or (nil? input-pattern)
             (boolean (re-find (re-pattern input-pattern) (pr-str (:tool/input example)))))
         (or (nil? pred)
             (let [f (get preds/predicates pred)]
               (assert f (str "unknown pred " pred))
               (boolean (f example spec)))))))

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/shell_effects.edn"))))

(defn- rule [id] (first (filter #(= id (:rule/id %)) rules)))

;;; ---------------------------------------------------------------------------
;;; The rules hold their own examples

(deftest every-rule-holds-its-examples
  (doseq [r rules
          [k expect] [[:fires true] [:passes false]]
          ex (get-in r [:rule/examples k])]
    (is (= expect (reference-fires? r ex))
        (str (:rule/id r) " " k " " (pr-str ex)))))

(deftest every-fires-example-depends-on-its-input
  (doseq [r rules ex (get-in r [:rule/examples :fires])]
    (is (not (reference-fires? r (assoc ex :tool/input {})))
        (str (:rule/id r) " fires on an empty input"))))

(deftest the-incident-is-refused-and-the-wrapped-form-passes
  (let [r (rule :guard/orphan-background-no-timeout)]
    (is (= :deny (:rule/verdict r)))
    (is (reference-fires? r {:tool/name "Bash" :tool/input {:command "sleep 600" :run_in_background true}}))
    (is (not (reference-fires? r {:tool/name "Bash"
                                  :tool/input {:command "timeout 660 sleep 600" :run_in_background true}})))))

;;; ---------------------------------------------------------------------------
;;; The parity audit

(deftest every-deny-naming-a-hive-tool-also-fires-for-its-native-twin
  (let [{:keys [checked unexampled failures]} (parity/audit reference-fires? rules)]
    (is (= #{:guard/orphan-background-no-timeout :guard/long-shell-must-be-async}
           (set checked)))
    (is (empty? unexampled))
    (is (empty? failures) (pr-str failures))))

(deftest the-audit-catches-a-tool-name-rule
  ;; The shape the incident had: a deny keyed on the hive tool's NAME and its
  ;; `timeout_ms` key. Restated for Bash it no longer fires, and the audit says so.
  (let [hive-only {:rule/id      :guard/long-hive-bash-must-be-async
                   :rule/verdict :deny
                   :rule/match   {:match/tool ["mcp__hive__bash"]
                                  :match/input-pattern ":timeout_ms\\s+600000"}
                   :rule/examples {:fires [{:tool/name "mcp__hive__bash"
                                            :tool/input {:command "make" :timeout_ms 600000}}]}}
        unexampled {:rule/id :guard/x :rule/verdict :deny
                    :rule/match {:match/tool ["mcp__hive__bash"]}}
        report (parity/audit reference-fires? [hive-only unexampled])]
    (is (= [:guard/long-hive-bash-must-be-async] (mapv :rule/id (:failures report))))
    (is (= [:guard/x] (:unexampled report)))))

(deftest advisories-are-not-audited
  (is (empty? (:checked (parity/audit reference-fires?
                                      [{:rule/id :w :rule/verdict :warn
                                        :rule/match {:match/tool ["mcp__hive__bash"]}}])))))

(deftest a-trailing-ampersand-restates-as-run-in-background
  (is (= [{:command "sleep 9 &"}
          {:command "sleep 9" :run_in_background true}]
         (parity/hive-bash->native-bash {:command "sleep 9 &"})))
  (is (= [{:command "ls" :timeout 5}] (parity/hive-bash->native-bash {:command "ls" :timeout_ms 5}))))

;;; ---------------------------------------------------------------------------
;;; Properties over the effect

(def gen-cmd
  (gen/elements ["sleep 600" "make" "clojure -M:test" "until test -f x; do sleep 5; done"
                 "kubectl logs -f p" "tail -f log" "cd /x && make" "make 2>&1 | tail -5"]))

(def gen-tool (gen/elements ["Bash" "mcp__hive__bash" "mcp__emacs__bash"]))

(defspec wrapping-in-timeout-always-passes 200
  (prop/for-all [c gen-cmd n (gen/choose 1 1800) tool gen-tool]
    (let [r (rule :guard/orphan-background-no-timeout)
          wrapped (str "timeout " n " bash -c '" (str/replace c "'" "") "'")]
      (and (not (reference-fires? r {:tool/name tool :tool/input {:command wrapped :run_in_background true}}))
           (not (reference-fires? r {:tool/name tool :tool/input {:command (str wrapped " &")}}))))))

(defspec background-is-judged-alike-on-every-shell-tool 200
  (prop/for-all [c gen-cmd tool gen-tool]
    (let [r (rule :guard/orphan-background-no-timeout)
          via-flag (reference-fires? r {:tool/name tool :tool/input {:command c :run_in_background true}})
          via-amp  (reference-fires? r {:tool/name tool :tool/input {:command (str "(" c ") &")}})]
      (and via-flag via-amp))))

(defspec long-foreground-is-judged-alike-on-every-shell-tool 200
  (prop/for-all [ms (gen/choose 1000 900000)]
    (let [r      (rule :guard/long-shell-must-be-async)
          native (reference-fires? r {:tool/name "Bash" :tool/input {:command "make" :timeout ms}})
          hive   (reference-fires? r {:tool/name "mcp__hive__bash" :tool/input {:command "make" :timeout_ms ms}})]
      (= native hive (> ms shell/long-threshold-ms)))))
