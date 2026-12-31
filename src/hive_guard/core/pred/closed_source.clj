;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.core.pred.closed-source
  "`:pred/closed-source-leak`, a guard predicate that keeps closed (proprietary)
   hive code out of open-source repos: hive-mcp, its docs, every EPL/AGPL lib.

   WHO IS OPEN, WHO IS CLOSED. Each repo says so itself: `version.edn` carries
   `:license {:name ...}`. A name containing `Proprietary` (the fleet spelling is
   `LicenseRef-Proprietary`) is closed; any other declared licence is open; a
   repo with no readable `version.edn` is unknown and is NOT judged, so a scratch
   dir or a repo outside the fleet is never refused.

   WHAT COUNTS AS CLOSED MATERIAL. Derived, never hand-listed, from the closed
   repos under `:match/closed-roots` (default `default-roots`):
     - the SPDX tag `LicenseRef-Proprietary` (a closed file's header),
     - each closed lib's Maven coordinate, e.g. `io.github.hive-agi/hive-carto`,
     - each closed lib's top namespace prefix USED QUALIFIED, e.g.
       `hive-carto.core` or `hive-carto.scan/run!`. A bare product name
       (\"works with hive-carto\") is NOT material: docs may name a product.
   A prefix that an open repo also ships is dropped from the closed set, so a
   shared top namespace never makes an open repo's own code look closed.

   WHAT IS JUDGED. Only the lines a Write / Edit / MultiEdit ADDS to a file whose
   repo is open (same added-line logic as `:pred/md-content-write`). Removing
   closed material always passes.

   EXCEPTIONS. A legitimate case asks the operator for a guard waiver; the
   refusal detail (`leak-detail`) names the exact match so the request can cite
   it. A recurring legitimate name goes in the open repo's
   `.hive-guard/closed-allow.edn`, a vector of exact marker strings (e.g.
   `[\"io.github.hive-agi/hive-carto\"]`), or in `:match/allow`.

   Match spec:

     {:match/pred         :pred/closed-source-leak
      :match/closed-roots [\"~/PP/hive\"]      ; optional
      :match/allow        [\"...\"]}           ; optional

   KNOWN LIMITS (textual, not a sandbox): a shell write (`cat > f`, `sed -i`) is
   not judged here, and a paraphrase of closed design is invisible. The commit
   and publish gates cover the first; review covers the second."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.md-index :as md]))

;; ---------------------------------------------------------------------------
;; Home, roots, paths

(def ^:dynamic *home*
  "Home directory `~` expands to. Dynamic so tests point it at a fixture tree."
  nil)

(defn- home [] (or *home* (System/getProperty "user.home")))

(def default-roots
  "Directories whose immediate children are scanned for closed repos."
  ["~/PP/hive"])

(defn expand
  "`p` with a leading `~` replaced by the home directory."
  [p]
  (let [p (str p)]
    (if (or (= p "~") (str/starts-with? p "~/"))
      (str (home) (subs p 1))
      p)))

(def spdx-tag
  "The fleet's SPDX licence tag for a closed file."
  "LicenseRef-Proprietary")

;; ---------------------------------------------------------------------------
;; Repo classification (boundary: reads version.edn)

(defn- read-version-edn [dir]
  (try
    (let [f (io/file dir "version.edn")]
      (when (.isFile f) (edn/read-string (slurp f))))
    (catch Exception _unreadable nil)))

(defn license-class
  "`:closed`, `:open`, or nil (unknown) for a parsed version.edn map."
  [version]
  (let [nm (get-in version [:license :name])]
    (cond
      (not (string? nm))                 nil
      (str/includes? nm "Proprietary")   :closed
      (str/blank? nm)                    nil
      :else                              :open)))

(defn repo-root
  "The nearest directory at or above `path` that holds a `version.edn`, or nil."
  [path]
  (loop [f (some-> path expand io/file .getAbsoluteFile)]
    (cond
      (nil? f) nil
      (.isFile (io/file f "version.edn")) (.getPath f)
      :else (recur (.getParentFile f)))))

(defn repo-class
  "{:root dir :class :open|:closed} for the repo that holds `path`, or nil."
  [path]
  (when-let [root (repo-root path)]
    (when-let [c (license-class (read-version-edn root))]
      {:root root :class c})))

;; ---------------------------------------------------------------------------
;; The closed-material index (boundary: scans roots, cached)

(defn- top-prefixes
  "Top namespace prefixes a repo ships: one per directory directly under each
   of its src dirs, `_` spelled `-`."
  [dir version]
  (into #{}
        (comp (map #(io/file dir %))
              (filter #(.isDirectory ^java.io.File %))
              (mapcat #(.listFiles ^java.io.File %))
              (filter #(.isDirectory ^java.io.File %))
              (map #(str/replace (.getName ^java.io.File %) "_" "-"))
              (remove #(str/starts-with? % ".")))
        (let [ds (:src-dirs version)]
          (if (and (sequential? ds) (seq ds)) (filter string? ds) ["src"]))))

(defn- artifact [lib]
  (some-> lib str (str/split #"/") last))

(defn namespace-prefix?
  "Is `p` a real namespace prefix of the lib `art` rather than a resource or
   tooling dir under src (`elisp`, `nvim`, `carto`)? The lib's own artifact
   name, or any dashed name (the fleet spells namespaces `hive-x`)."
  [p art]
  (boolean (or (= p art) (str/includes? p "-"))))

(defn- repo-facts [^java.io.File dir]
  (when-let [v (read-version-edn dir)]
    (when-let [c (license-class v)]
      (let [art (artifact (:lib v))]
        {:class    c
         :lib      (some-> (:lib v) str)
         :prefixes (into #{} (filter #(namespace-prefix? % art)) (top-prefixes dir v))}))))

(defn build-index
  "{:coordinates #{..} :prefixes #{..}} of closed material under `roots`.
   Pure over the filesystem it reads; `index` caches it."
  [roots]
  (let [repos  (for [r roots
                     :let [d (io/file (expand r))]
                     :when (.isDirectory d)
                     child (.listFiles d)
                     :when (.isDirectory ^java.io.File child)
                     :let [facts (repo-facts child)]
                     :when facts]
                 facts)
        closed (filter #(= :closed (:class %)) repos)
        open   (filter #(= :open (:class %)) repos)
        open-p (into #{} (mapcat :prefixes) open)]
    {:coordinates (into #{} (keep :lib) closed)
     :prefixes    (into #{} (comp (mapcat :prefixes) (remove open-p)) closed)}))

(def ttl-ms
  "How long a built index is reused."
  (* 5 60 1000))

(defonce ^:private cache (atom {}))

(defn index
  "The closed-material index for `roots`, rebuilt at most every `ttl-ms`."
  [roots]
  (let [k   [(home) (vec roots)]
        now (System/currentTimeMillis)
        hit (get @cache k)]
    (if (and hit (< (- now (:at hit)) ttl-ms))
      (:index hit)
      (let [ix (build-index roots)]
        (swap! cache assoc k {:at now :index ix})
        ix))))

(defn clear-cache!
  "Drop every cached index."
  []
  (reset! cache {}))

;; ---------------------------------------------------------------------------
;; Matching (pure)

(defn- ident-char? [c]
  (let [c (char c)]
    (or (Character/isLetterOrDigit c) (contains? #{\- \_ \. \/ \* \+ \! \? \' \> \<} c))))

(defn- qualified-at?
  "Does `line` use `prefix` as a qualified namespace starting at index `i`:
   not glued to a preceding identifier, followed by `.` or `/` and a letter?"
  [^String line ^String prefix i]
  (let [end (+ i (count prefix))]
    (and (or (zero? i) (not (ident-char? (.charAt line (dec i)))))
         (< (inc end) (count line))
         (contains? #{\. \/} (.charAt line end))
         (Character/isLetter (.charAt line (inc end))))))

(defn- prefix-hit? [^String line ^String prefix]
  (loop [from 0]
    (when-let [i (str/index-of line prefix from)]
      (if (qualified-at? line prefix i) true (recur (inc i))))))

(defn line-hits
  "Closed markers `line` carries: the SPDX tag, a closed coordinate, or a
   qualified closed namespace prefix. Each hit is {:kind k :marker s}."
  [line {:keys [coordinates prefixes]}]
  (let [line (str line)]
    (concat
     (when (str/includes? line spdx-tag) [{:kind :spdx :marker spdx-tag}])
     (for [c coordinates :when (str/includes? line c)] {:kind :coordinate :marker c})
     (for [p prefixes :when (prefix-hit? line p)] {:kind :namespace :marker p}))))

(defn leak-hits
  "Every hit in `lines`, minus those whose marker is in `allow`. Each hit
   carries the offending :line."
  [lines ix allow]
  (let [allow (set allow)]
    (vec (for [l lines
               h (line-hits l ix)
               :when (not (contains? allow (:marker h)))]
           (assoc h :line (str/trim (str l)))))))

;; ---------------------------------------------------------------------------
;; Boundary: the predicate

(defn- repo-allow [root]
  (try
    (let [f (io/file root ".hive-guard" "closed-allow.edn")]
      (when (.isFile f)
        (let [v (edn/read-string (slurp f))]
          (when (sequential? v) (filter string? v)))))
    (catch Exception _unreadable nil)))

(defn leaks
  "The hits a write event would add to an open repo, or nil when the event is
   not a write into an open repo. {:path :root :hits [..]}."
  [event match-spec]
  (let [in (:tool/input event)]
    (when (map? in)
      (when-let [raw-path (md/path-of in)]
        (let [path (expand raw-path)]
          (when-let [{:keys [root class]} (repo-class path)]
            (when (= :open class)
              (let [original (md/file-text path)
                    added    (md/added-lines original (md/resulting-text in original))
                    ix       (index (or (:match/closed-roots match-spec) default-roots))
                    allow    (concat (:match/allow match-spec) (repo-allow root))
                    hits     (leak-hits added ix allow)]
                (when (seq hits)
                  {:path path :root root :hits hits})))))))))

(defn pred-closed-source-leak
  "`:match/pred` implementation: the event adds closed material to a file in an
   open repo. Total: any failure answers false."
  [event match-spec]
  (boolean
   (try (seq (:hits (leaks event match-spec)))
        (catch Exception _ false))))

(defn leak-detail
  "One-paragraph explanation of what matched, for the refusal and the waiver
   request, or nil when nothing does."
  [event match-spec]
  (when-let [{:keys [path hits]} (try (leaks event match-spec) (catch Exception _ nil))]
    (str "Closed material in an open repo (" path "): "
         (str/join "; " (map (fn [{:keys [kind marker line]}]
                               (str (name kind) " `" marker "` in: " (subs line 0 (min 120 (count line)))))
                             (take 5 hits)))
         ". If this is a legitimate case, ask the operator for a waiver citing these markers;"
         " a recurring legitimate name goes in the repo's .hive-guard/closed-allow.edn.")))

(def detail-key
  "Where `detail-enricher` files its text under `:guard/details`."
  :guard/no-closed-source-in-open-repo)

(defn detail-enricher
  "Event enricher: attach `leak-detail` when the event is a leaking write."
  [event]
  (if-let [d (and (#{"Write" "Edit" "MultiEdit"} (:tool/name event))
                  (leak-detail event {}))]
    (assoc-in event [:guard/details detail-key] d)
    event))

(defn register-preds!
  "Install `:pred/closed-source-leak` in the guard's predicate registry."
  []
  (match/register-pred! :pred/closed-source-leak #'pred-closed-source-leak))
