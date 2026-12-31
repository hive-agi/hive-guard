;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;;
;; pattern-exempt: hive-guard depends on neither hive-system nor hive-shape-bash (see deps.edn), so a two-capture MCP tool-name split is spelled here rather than registered as a hive-system construct.

(ns hive-guard.projection.antigravity.tools
  "Antigravity tool calls, restated in the dialect guard rules are written in.

   A stratum of its own because it is the only part of the projection that
   translates a vendor's TOOL vocabulary rather than its envelope, and it is
   pure data-in/data-out: no GuardEvent, no wire shape, no rendering.

   Rules name Claude Code's tools and argument keys. Every function here is
   pure, total, never throws, and never drops a call: an unknown tool keeps its
   own name, and no input is discarded."
  (:require [clojure.string :as str]
            [hive-guard.dialect :as dialect]))

(defn- alias-key
  "`m` with `to` set from `from` when `m` carries `from` and lacks `to`."
  [m from to]
  (if (and (map? m) (contains? m from) (not (contains? m to)))
    (assoc m to (get m from))
    m))

(defn- non-blank
  "`x` when it is a non-blank string, else nil."
  [x]
  (when (and (string? x) (not (str/blank? x))) x))

(defn- file-path
  "`in` with `:file_path` aliased from whichever spelling of the path it uses."
  [in]
  (-> in
      (alias-key :Path :file_path)
      (alias-key :TargetFile :file_path)
      (alias-key :path :file_path)))

(defn- keyed
  "`in` with `to` aliased from `from`: one argument rename, for readability."
  [in from to]
  (alias-key in from to))

(defn- chunk-list
  "The hunk list `in` carries, under either spelling, or nil."
  [in]
  (some #(when (sequential? (get in %)) (get in %)) [:Edits :ReplacementChunks]))

(defn- chunk-pair
  "One hunk as `{:old_string :new_string}`, or nil when it names neither side."
  [c]
  (let [old  (or (:Target c) (:TargetContent c))
        new' (or (:Replacement c) (:ReplacementContent c))]
    (when (or (some? old) (some? new'))
      {:old_string (or old "") :new_string (or new' "")})))

(defn- multi-edit
  "The `MultiEdit` a hunk list amounts to: the hunks under `:edits`, and their
   joined text under `:old_string`/`:new_string` unless `in` already names them."
  [in chunks]
  (let [pairs (into [] (keep chunk-pair) chunks)
        base  (file-path in)]
    ["MultiEdit"
     (cond-> (assoc base :edits pairs)
       (not (contains? base :old_string))
       (assoc :old_string (str/join "\n" (map :old_string pairs)))

       (not (contains? base :new_string))
       (assoc :new_string (str/join "\n" (map :new_string pairs))))]))

(defn- single-edit
  "The `Edit` one hunk amounts to."
  [in]
  ["Edit" (-> in
              (file-path)
              (keyed :Target :old_string)
              (keyed :TargetContent :old_string)
              (keyed :Replacement :new_string)
              (keyed :ReplacementContent :new_string))])

(defn- edit-calls
  "The tool name and input an edit amounts to.

   One hunk is an `Edit`. A chunk list is a `MultiEdit` carrying the hunks, AND
   the joined hunk text under `:old_string`/`:new_string`, so a rule keyed on
   `:new_string` fires on a multi-hunk edit instead of reading it as a call it
   cannot see into."
  [in]
  (if-let [chunks (chunk-list in)]
    (multi-edit in chunks)
    (single-edit in)))

(def ^:private mcp-eager
  "An eager MCP tool name: `mcp_<server>_<tool>`."
  #"^mcp_([^_]+)_(.+)$")

(defn- eager-mcp
  "`[server tool]` when `tool-name` is an eager MCP tool name, else nil."
  [tool-name]
  (when-not (str/starts-with? tool-name "mcp__")
    (when-let [[_ server tool] (re-matches mcp-eager tool-name)]
      [server tool])))

(defn- bash-call
  "`run_command` as `Bash`. A daemon command runs in the background."
  [in]
  ["Bash" (cond-> (-> in
                      (keyed :CommandLine :command)
                      (keyed :WaitMsBeforeAsync :timeout))
            (and (contains? #{true "true"} (:IsDaemon in))
                 (not (contains? in :run_in_background)))
            (assoc :run_in_background true))])

(defn- read-call
  "`read_file`/`view_file` as `Read`."
  [in]
  ["Read" (-> in
              (file-path)
              (keyed :AbsolutePath :file_path)
              (keyed :StartLine :offset)
              (keyed :EndLine :limit))])

(defn- write-call
  "`write_file`/`write_to_file` as `Write`."
  [in]
  ["Write" (-> in
               (file-path)
               (keyed :Content :content)
               (keyed :CodeContent :content))])

(defn- mcp-call
  "`call_mcp_tool` as `mcp__<server>__<tool>` with the server's own arguments
   unchanged, or nil when it names no server or no tool."
  [in]
  (when (and (non-blank (:ServerName in)) (non-blank (:ToolName in)))
    [(str "mcp__" (:ServerName in) "__" (:ToolName in))
     (if (map? (:Arguments in)) (:Arguments in) {})]))

(defn- grep-call
  "`grep_search` as `Grep`."
  [in]
  ["Grep" (-> in
              (keyed :SearchPath :path)
              (keyed :Path :path)
              (keyed :Query :pattern))])

(defn- agent-call
  "`invoke_subagent` as `Agent`. A branched or shared workspace is a worktree."
  [in]
  ["Agent" (cond-> (-> in
                       (keyed :Prompt :prompt)
                       (keyed :Model :model)
                       (keyed :Role :description)
                       (keyed :TypeName :subagent_type))
             (and (contains? #{"branch" "share"} (:Workspace in))
                  (not (contains? in :isolation)))
             (assoc :isolation "worktree"))])

(defn- workflow-call
  "`run_workflow` as `Workflow`."
  [in]
  ["Workflow" (-> in
                  (keyed :Script :script)
                  (keyed :ScriptPath :script_path)
                  (keyed :Cwd :cwd)
                  (keyed :Args :args)
                  (keyed :Description :description))])

(def ^:private restaters
  "Antigravity tool name -> the fn restating its input. A fn answering nil
   leaves the call to `unknown-call`."
  {"run_command"                bash-call
   "read_file"                  read-call
   "view_file"                  read-call
   "write_file"                 write-call
   "write_to_file"              write-call
   "edit_file"                  edit-calls
   "replace_file_content"       edit-calls
   "multi_replace_file_content" edit-calls
   "multi_edit_file"            edit-calls
   "call_mcp_tool"              mcp-call
   "grep_search"                grep-call
   "invoke_subagent"            agent-call
   "run_workflow"               workflow-call})

(defn- unknown-call
  "An unknown tool keeps its name. An `mcp_<server>_<tool>` name is the MCP call
   it spells; anything else keeps its own name and, when it is a file tool by
   name, still gains :file_path."
  [tool-name in]
  (if-let [[server tool] (eager-mcp tool-name)]
    [(str "mcp__" server "__" tool) in]
    [tool-name (cond-> in (dialect/file-tool? tool-name) (file-path))]))

(defn restate-tool
  "`[tool-name tool-input]` for an Antigravity call, in the Claude dialect rules
   are written in. Pure, total, never throws: an unknown tool keeps its name,
   and a file tool still gains `:file_path` from `:path`.

   A `call_mcp_tool` becomes `mcp__<server>__<tool>` with the server's own
   arguments unchanged, which is the exact shape the engine's MCP floor
   fingerprints."
  [tool-name in]
  (let [in (if (map? in) in {})]
    (or (some-> (get restaters tool-name) (apply [in]))
        (unknown-call tool-name in))))

(defn use-id
  "The tool call id `raw` carries, or nil. Antigravity reports it on both tool
   hooks so a pre-tool advisory can be matched to the post-tool result."
  [raw]
  (non-blank (or (get-in raw [:toolCall :id]) (get raw :tool_use_id) (get raw :toolUseId))))
