;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.dialect
  "Vendor tool calls, restated in the tool dialect guard rules are written in.

   Rules name Claude Code's tools and argument keys (`Edit` + `:file_path`).
   Every function here is pure, never throws, and only ADDS keys: the vendor's
   own spelling stays in the input beside the dialect one."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]))

(def file-tools
  "Tool names, case-folded, whose Claude form addresses its file as `:file_path`."
  #{"read" "write" "edit" "multiedit" "notebookedit"})

(defn file-tool?
  "True when `tool-name` names one of `file-tools`, compared case-folded."
  [tool-name]
  (contains? file-tools (some-> tool-name name str/lower-case)))

(defn alias-key
  "`m` with `to` set from `from` when `m` carries `from` and lacks `to`."
  [m from to]
  (if (and (map? m) (contains? m from) (not (contains? m to)))
    (assoc m to (get m from))
    m))

(defn camel->snake
  "`fooBarBaz` -> `foo_bar_baz`, as a keyword. Leaves a name with no capital as is."
  [k]
  (keyword (str/lower-case (str/replace (name k) #"([a-z0-9])([A-Z])" "$1_$2"))))

(defn snake-keys
  "`m` with a snake_case twin added for every camelCase top-level key."
  [m]
  (if (map? m)
    (reduce (fn [acc k]
              (let [s (camel->snake k)]
                (cond-> acc (not= s k) (alias-key k s))))
            m
            (filter keyword? (keys m)))
    m))

(defn path-keyed-input
  "Tool input `in` for `tool-name` with `:file_path` aliased from `:path` when
   the tool is a file tool."
  [tool-name in]
  (cond-> in (file-tool? tool-name) (alias-key :path :file_path)))

;; ---------------------------------------------------------------------------
;; codex apply_patch

(def ^:private header-re
  #"^\*\*\* (Add File|Update File|Delete File|Move to): (.+)$")

(defn- header [line]
  (when-let [[_ kind path] (re-matches header-re line)]
    [kind (str/trim path)]))

(defn- body-lines [lines prefix]
  (->> lines
       (keep #(when (str/starts-with? % prefix) (subs % 1)))
       (str/join "\n")))

(defn- op-of [kind]
  (case kind "Add File" :add "Update File" :update "Delete File" :delete))

(defn patch-ops
  "The file operations in apply_patch text `patch`, in patch order.

   Each op is {:op :add|:update|:delete :path string :added string :removed string},
   plus :move-to string on an update that renames. Nil or text with no file
   header answers []."
  [patch]
  (let [lines (str/split-lines (or patch ""))]
    (loop [ls lines cur nil body [] out []]
      (let [flush (fn [out]
                    (if cur
                      (conj out (assoc cur
                                       :added   (body-lines body "+")
                                       :removed (body-lines body "-")))
                      out))]
        (if-let [l (first ls)]
          (if-let [[kind path] (header l)]
            (if (= kind "Move to")
              (recur (rest ls) (some-> cur (assoc :move-to path)) body out)
              (recur (rest ls) {:op (op-of kind) :path path} [] (flush out)))
            (recur (rest ls) cur (conj body l) out))
          (flush out))))))

(defn- resolve-path [cwd path]
  (if (or (str/blank? cwd) (.isAbsolute (io/file path)))
    path
    (str (io/file cwd path))))

(defn op->calls
  "The Claude-dialect tool calls one patch op amounts to, paths resolved against
   `cwd` when relative.

   :add -> Write; :update and :delete -> Edit; a rename adds a Write of the
   destination."
  [cwd {:keys [op path added removed move-to]}]
  (let [p (resolve-path cwd path)]
    (cond-> [(case op
               :add {:tool_name "Write"
                     :tool_input {:file_path p :content added}}
               (:update :delete) {:tool_name "Edit"
                                  :tool_input {:file_path p
                                               :old_string removed
                                               :new_string (if (= op :delete) "" added)}})]
      move-to (conj {:tool_name "Write"
                     :tool_input {:file_path (resolve-path cwd move-to) :content added}}))))

(defn patch->calls
  "Every Claude-dialect tool call apply_patch text `patch` amounts to."
  [cwd patch]
  (into [] (mapcat (partial op->calls cwd)) (patch-ops patch)))
