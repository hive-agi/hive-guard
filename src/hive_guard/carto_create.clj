;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.carto-create
  "`:pred/carto-creates-path`: a file tool is about to CREATE a source file
   that carto `create-file` would create and index in the same call.

   Three conjuncts: carto's create-file handler is LOADED in this image (a
   namespace on the classpath but never required does not count), the target
   path matches the regex source at `:match/creates-path` (default
   `default-creates-path`), and nothing exists at that path yet. Overwrites
   are other rules' business."
  (:require [clojure.java.io :as io]))

(def carto-create-handler
  "The var whose presence means carto can create files in this image."
  'hive-carto.cartography.handlers.form-ops/handle-create-file)

(def default-creates-path
  "Extensions carto create-file indexes on creation, measured 2026-10-14:
   Clojure family, Go, Rust, Zig, Dart. Python is absent: the file is
   written but its forms do not index."
  ".*\\.(clj[csxdr]?|cljel|bb|go|rs|zig|dart)")

(defn loaded-var?
  "True when `sym` names a var in a namespace this image has ALREADY loaded.
   Never loads anything."
  [sym]
  (boolean (some-> (find-ns (symbol (namespace sym)))
                   (ns-resolve (symbol (name sym))))))

(def ^:dynamic *carto-loaded?*
  "Port: () -> boolean, read per call."
  #(loaded-var? carto-create-handler))

(def ^:dynamic *path-exists?*
  "Port: (path) -> boolean, read per call."
  #(.exists (io/file ^String %)))

(defn target-path
  "The path a file tool's input names, under whichever key its tool spells it."
  [input]
  (some (fn [k] (let [v (get input k)] (when (and (string? v) (seq v)) v)))
        [:file_path :path :file "file_path" "path" "file"]))

(def ^:dynamic *under-manifest?*
  "Port: (path) -> boolean, read per call. True when a `.hive-project.edn`
   manifest sits in the path's directory or any directory above it. A path
   under no manifest is not in a project, so carto has no scope to index it
   into."
  (fn [path]
    (loop [dir (.getParentFile (io/file ^String path))]
      (cond (nil? dir) false
            (.isFile (io/file dir ".hive-project.edn")) true
            :else (recur (.getParentFile dir))))))

(defn creates-indexed-source?
  "Pure: the creation conjunction over already-collected facts. `:in-project?`
   is true when a manifest governs the path; an absent value reads as true, so
   a caller that cannot say keeps the rule's old behaviour."
  [{:keys [path re loaded? exists? in-project?] :or {in-project? true}}]
  (boolean (and loaded? path in-project? (re-matches (re-pattern re) path) (not exists?))))

(defn creates-path?
  "`:pred/carto-creates-path` over the event's tool input."
  [event spec]
  (let [path (target-path (:tool/input event))]
    (creates-indexed-source?
     {:path        path
      :re          (or (:match/creates-path spec) default-creates-path)
      :loaded?     (and path (*carto-loaded?*))
      :exists?     (and path (*path-exists?* path))
      :in-project? (boolean (and path (*under-manifest?* path)))})))
