;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pred.credential-text
  "Credential-path predicates that exempt a TEXT file sharing a credential
   extension (a JSON `.pfx` effect manifest is not a PKCS#12 bundle).

     :pred/shell-reads-credential
       `:pred/shell-reads-path` over `:match/reads-path`, minus every read
       target that matches `:match/text-exempt-path` AND is `text-file?`.

     :pred/input-credential-path
       Some key of `:match/credential-input` ({input-key regex-source}) holds
       a value full-matching its regex that is not exempt the same way.

   `text-file?` reads at most 64 bytes and never returns them. A path that is
   absent, unreadable, a directory, empty, or whose first non-blank byte is
   not `{` or `[` is not text: it stays judged as a credential."
  (:require [clojure.string :as str]
            [hive-guard.core.match :as match])
  (:import [java.io File FileInputStream]))

;; pattern-exempt: every regex here is a rule-supplied SOURCE (:match/reads-path,
;; :match/text-exempt-path, :match/credential-input), compiled by
;; match/rule-pattern exactly as the engine's own path predicates do.

(def ^:private sniff-bytes 64)

(defn- resolve-file ^File [cwd path]
  (let [f (File. (str path))]
    (if (or (.isAbsolute f) (str/blank? cwd)) f (File. (str cwd) (str path)))))

(defn text-file?
  "True when `path` (relative ones resolved against `cwd`) is a regular file
   whose first non-whitespace byte, within the first 64, is `{` or `[`."
  ([path] (text-file? nil path))
  ([cwd path]
   (try
     (let [f (resolve-file cwd path)]
       (boolean
        (when (.isFile f)
          (with-open [in (FileInputStream. f)]
            (let [buf (byte-array sniff-bytes)
                  n   (.read in buf)]
              (when (pos? n)
                (some (fn [i]
                        (let [b (aget buf i)]
                          (cond (#{9 10 13 32} b) nil
                                (#{123 91} b)     true
                                :else             false)))
                      (range n))))))))
     (catch Exception _unreadable-stays-a-credential false))))

(defn- compiled [src]
  (when (string? src)
    (try (match/rule-pattern src)
         (catch Exception _bad-source-matches-nothing nil))))

(defn- exempt? [match-spec cwd path]
  (let [re (compiled (:match/text-exempt-path match-spec))]
    (boolean (and re (re-find re (str path)) (text-file? cwd path)))))

(defn pred-shell-reads-credential
  "`:pred/shell-reads-credential`: see the namespace docstring."
  [event match-spec]
  (let [re  (compiled (:match/reads-path match-spec))
        cwd (match/event-cwd event)]
    (boolean
     (when re
       (some #(and (re-find re %) (not (exempt? match-spec cwd %)))
             (match/read-targets (match/command-of event)
                                 (:match/ssh-pull-hosts match-spec)))))))

(defn pred-input-credential-path
  "`:pred/input-credential-path`: see the namespace docstring."
  [event match-spec]
  (let [in  (:tool/input event)
        cwd (match/event-cwd event)]
    (boolean
     (when (map? in)
       (some (fn [[k src]]
               (let [v  (or (get in k) (get in (name k)))
                     re (compiled src)]
                 (and (string? v) re (re-matches re v)
                      (not (exempt? match-spec cwd v)))))
             (:match/credential-input match-spec))))))

(defn register-preds!
  "Install this namespace's predicates in the guard registry. Idempotent."
  []
  (match/register-pred! :pred/shell-reads-credential #'pred-shell-reads-credential)
  (match/register-pred! :pred/input-credential-path #'pred-input-credential-path))

(register-preds!)
