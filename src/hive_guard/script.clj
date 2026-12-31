;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.script
  "Script following: the command segments a shell call runs through a script
   file, contributed to the guard engine's segment-expander port.

   `bash scan.sh` spells one command and runs many. The engine's matchers read
   segments, so this hands them the script's own commands and every rule over
   argv, reads and writes judges the script by what it runs.

   Two soft seams, neither a load-time require: the engine's
   `register-segment-expander!` (hive-knowledge) and the shell analysis
   (`hive-shape-bash.effects`). Where either is absent nothing is registered and
   `install!` says which."
  (:require [clojure.java.io :as io]
            [taoensso.timbre :as log]
            [hive-guard.core.match :as match]))

(def expander-key :hive-guard/script-segments)

(def max-script-bytes
  "A script larger than this is not followed."
  262144)

(defn read-script
  "The text of the script at absolute `path`, or nil: not absolute, not a
   regular readable file, or larger than `max-script-bytes`. Never throws."
  [path]
  (try
    (let [f (io/file (str path))]
      (when (and (.isAbsolute f) (.isFile f) (.canRead f)
                 (<= (.length f) (long max-script-bytes)))
        (slurp f)))
    (catch Throwable _ nil)))

(defn host-vars
  "The variables a script path may name that mean the same in every session."
  []
  (let [home (System/getProperty "user.home")]
    (cond-> {} home (assoc "HOME" home))))

(defn script-segments
  "The segments of every command `command` runs that its own top level does
   not spell: a script file's commands, a `find -exec` command with `{}` bound
   to the selection, a `find -delete` as an `rm`, an `eval`, a substitution, a
   `-c` payload. `cwd` is the directory the call runs in (nil when unknown).

   `ports` is {:analyze f :segments f :read-script f :vars map}: `analyze` and
   `segments` are hive-shape-bash.effects' own, `read-script` is
   (fn [path] -> text|nil). Commands the text spells at its top level are left
   out: the engine already has those."
  ([ports command] (script-segments ports command nil))
  ([{:keys [analyze segments read-script vars]} command cwd]
   (let [{:keys [invocations]} (analyze command {:read-script read-script :vars vars :cwd cwd})]
     (vec (segments (filter #(or (:script %) (:via %)) invocations))))))

(def ^:private cache-ttl-ms
  "One tool call is judged by many rules, each asking for the same command's
   segments within milliseconds."
  2000)

(defn expander
  "The (fn [command segments]) the engine's port takes, over `ports`.
   `(:cwd ports)`, when given, is (fn [] dir|nil): the directory of the call
   being judged. The last answer is kept for `cache-ttl-ms` per command and
   directory, so the rules judging one call read the script once."
  [ports]
  (let [last-answer (atom nil)
        cwd-of      (or (:cwd ports) (constantly nil))]
    (fn [command _segments]
      (let [now (System/currentTimeMillis)
            cwd (cwd-of)
            {c :command d :cwd at :at segs :segments} @last-answer]
        (if (and (= c command) (= d cwd) at (< (- now (long at)) (long cache-ttl-ms)))
          segs
          (let [segs (script-segments ports command cwd)]
            (reset! last-answer {:command command :cwd cwd :at now :segments segs})
            segs))))))

(defn- soft-resolve [sym]
  (try (requiring-resolve sym) (catch Throwable _ nil)))

(defn install!
  "Register the script expander with the guard engine (`hive-guard.core.match`).
   Total: answers {:installed? true :key k} or {:installed? false :reason kw}.
   The engine's `*cwd*` tells the expander where the call runs."
  []
  (let [analyze  (soft-resolve 'hive-shape-bash.effects/analyze)
        segments (soft-resolve 'hive-shape-bash.effects/segments)]
    (if (or (nil? analyze) (nil? segments))
      {:installed? false :reason :parser-absent}
      (try
        (match/register-segment-expander!
         expander-key
         (expander {:analyze analyze :segments segments
                    :read-script read-script :vars (host-vars)
                    :cwd #(deref #'match/*cwd*)}))
        (log/info "hive-guard: script segment expander installed")
        {:installed? true :key expander-key}
        (catch Throwable e
          (log/warn e "hive-guard: could not install the script segment expander")
          {:installed? false :reason :install-threw})))))
