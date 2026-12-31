;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pred.temp-cleanup
  "`:pred/temp-without-cleanup`, a guard predicate that warns when a write adds
   code that creates a temporary directory or file, and the file it leaves
   behind never deletes one.

   WHY. /tmp is a tmpfs on the operator's machine: what lands there is RAM.
   On 2026-12-16 the host had 14,938 `hive-domain-*` test directories (2.6 GB)
   in /tmp, each made by `Files/createTempDirectory` in a test helper and never
   removed, plus 1.5 GB of `go-build*` debris. Memory only grew until a manual
   sweep.

   WHAT IS JUDGED. A source write (not prose, not data: see `prose-exts`):
     - a creation marker (`creation-markers`) in a line the write ADDS, and
     - no cleanup marker (`cleanup-markers`) anywhere in the text the file
       holds after the write.
   Both are plain substring scans, no regex: the rule is a WARNING that points
   at the missing delete, never a refusal, so a false hit costs one line of
   advice.

   Inputs understood: a Write's `:content`, an Edit / MultiEdit's replacements
   applied to the file on disk (`md-index/resulting-text`), and a form tool's
   `:new_body` (carto write-form / insert-form), judged against the file it is
   added to. Total: anything else answers false."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.md-index :as md]))

;; ---------------------------------------------------------------------------
;; Pure

(def creation-markers
  "Calls that create a temp directory or file that nothing removes for you."
  ["createTempDirectory" "createTempFile" "createTempDir"   ; java.nio Files, java.io File
   "fs/create-temp-dir" "fs/create-temp-file"              ; babashka.fs
   "mkdtemp" "mkstemp"                                     ; python tempfile, node fs, C
   "os.MkdirTemp(" "os.CreateTemp("                        ; go
   "ioutil.TempDir(" "ioutil.TempFile("                    ; go, legacy
   "mktemp"])                                              ; shell

(def cleanup-markers
  "Calls that delete a temp directory or file, or scope one so it is deleted."
  ["deleteOnExit" "deleteRecursively"
   "delete-tree" "delete-dir" "delete-recursively" "delete-on-exit"
   "fs/delete" "Files/delete" "Files.delete"
   "(.delete " "(.delete)" ".delete()"
   "with-temp-dir" "with-temp-file" "with-temp-directory"
   "shutil.rmtree" "TemporaryDirectory"
   "os.Remove" "t.TempDir(" "t.Cleanup("
   "rmSync" "rmdirSync" "fs.rm(" "fsPromises.rm("
   "rm -rf" "rm -fr" "rm -r "])

(def prose-exts
  "File extensions that hold prose or data, never run code: not judged."
  #{"md" "markdown" "org" "txt" "adoc" "rst" "edn" "json" "yaml" "yml" "toml" "csv"})

(defn- holds-any? [markers s]
  (boolean (and (string? s) (some #(str/includes? s %) markers))))

(defn creates-temp?
  "Does `text` call something that creates a temp directory or file?"
  [text]
  (holds-any? creation-markers text))

(defn- shell-trap-exit? [s]
  (boolean (some #(and (str/includes? % "trap ") (str/includes? % "EXIT"))
                 (str/split-lines s))))

(defn cleans-up?
  "Does `text` call something that deletes a temp directory or file, or a
   shell `trap ... EXIT` that can?"
  [text]
  (and (string? text)
       (or (holds-any? cleanup-markers text) (shell-trap-exit? text))))

(defn- ext [path]
  (let [n (.getName (io/file path))
        i (str/last-index-of n ".")]
    (when (and i (pos? i)) (str/lower-case (subs n (inc i))))))

(defn judged-path?
  "Is `path` source code, as opposed to prose or data?"
  [path]
  (and (string? path) (not (contains? prose-exts (ext path)))))

(defn- field [m k]
  (when (map? m)
    (let [v (get m k (get m (name k)))]
      (when (string? v) v))))

(defn path-of
  "The file the input writes, under whichever key its tool spells it."
  [in]
  (or (md/path-of in) (field in :file)))

(defn after-text
  "The text the file holds after the write, given its `original` text (nil
   when absent). A form tool's `:new_body` is appended to the original; a
   `:find` / `:replace` pair (carto find-replace) is applied to it."
  [in original]
  (let [body (field in :new_body)
        rep  (field in :replace)]
    (cond
      body  (str original "\n" body)
      rep   (md/resulting-text {:old_string (or (field in :find) "") :new_string rep}
                               original)
      :else (md/resulting-text in original))))

(defn leaks-temp?
  "Does the write add a temp creation to a file that never cleans one up?
   `read-text` is the effect, (fn [path] -> text or nil), injected so this
   stays pure."
  [in path read-text]
  (let [original (read-text path)
        after    (after-text in original)
        added    (str/join "\n" (md/added-lines original after))]
    (and (creates-temp? added) (not (cleans-up? after)))))

;; ---------------------------------------------------------------------------
;; Boundary

(defn pred-temp-without-cleanup
  "`:match/pred` implementation: the event writes source code that adds a temp
   directory or file creation, and the file never deletes one."
  [event _match-spec]
  (let [in (:tool/input event)]
    (boolean
     (when (map? in)
       (when-let [path (path-of in)]
         (and (judged-path? path)
              (leaks-temp? in path md/file-text)))))))

(defn register-preds!
  "Install `:pred/temp-without-cleanup` in the guard's predicate registry."
  []
  (match/register-pred! :pred/temp-without-cleanup #'pred-temp-without-cleanup))
