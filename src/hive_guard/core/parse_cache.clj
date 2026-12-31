;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.parse-cache
  "The per-evaluation parse cache, as a leaf namespace.

   `hive-guard.core.match` owns the evaluation (`with-parse-cache` binds the
   cache for one decision), but the readers it calls, `hive-guard.core.argv`
   among them, cannot require `match` without a cycle. `match` binds
   `*cache*` here to the SAME map it binds its own `*parse-cache*` to, so a
   reader that memoizes through `memo` shares the one evaluation cache.
   Unbound, `memo` simply calls its thunk. No dependencies.")

(def ^:dynamic *cache*
  "The evaluation's mutable parse cache (a java.util.HashMap), or nil."
  nil)

(defn memo
  "The value of `(f)`, computed at most once per evaluation for the key
   `[kind k]`. Without a bound `*cache*` it simply calls `f`."
  [kind k f]
  (if-let [^java.util.HashMap c *cache*]
    (let [key [kind k]]
      (if (.containsKey c key)
        (.get c key)
        (let [v (f)]
          (.put c key v)
          v)))
    (f)))
