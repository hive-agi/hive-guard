;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.caller
  "Who a guarded call is attributed to. Pure.

   The `agent_id` argument of a tool call is written by the model, so anyone
   can claim to be anyone with it. The transport stamps its own caller id on
   every request (`_caller_id`: `coordinator:<session>` or the ling id), and a
   spawn credential, when it verifies, upgrades that caller id to a verified
   one. Attribution follows the order hive-mcp uses for memory writes
   (hive-mcp.agent.context/attribution):

     verified caller id  -> :verified   (credential checked by the host)
     transport caller id -> :transport  (stamped by the transport, not the model)
     agent_id argument   -> :args       (model-controlled: UNVERIFIED)

   When either of the first two is present the argument never decides who the
   call is, so a forged `agent_id` cannot move a refusal onto someone else.

   Tags are ADDED, never rewritten: the legacy `agent:<claimed>` tag stays so
   existing queries keep working; `agent-session:<id>` names the transport
   identity, `agent-verified` marks a verified one, `agent-unverified` marks a
   record that only had the claim to go on."
  (:require [clojure.string :as str]))

(def verified-tag "agent-verified")
(def unverified-tag "agent-unverified")

(defn- present [s]
  (when (and (string? s) (not (str/blank? s))) s))

(defn transport-caller-id
  "The transport-stamped caller id carried by `raw` (an MCP dispatch context):
   an explicit `:caller-id`, else the `_caller_id` the transport left in the
   tool arguments. nil when absent."
  [{:keys [caller-id input]}]
  (or (present caller-id)
      (when (map? input)
        (or (present (get input :_caller_id))
            (present (get input "_caller_id"))))))

(defn resolve-caller
  "-> {:id :source :claimed} from {:verified-id :caller-id :claimed-id}.
   :source is :verified, :transport or :args (nil when nothing is known);
   :id is nil only when every input is blank. :claimed is the argument's
   claim, kept for the legacy tag."
  [{:keys [verified-id caller-id claimed-id]}]
  (let [claimed (present claimed-id)]
    (cond-> (if-let [v (present verified-id)]
              {:id v :source :verified}
              (if-let [c (present caller-id)]
                {:id c :source :transport}
                {:id claimed :source (when claimed :args)}))
      claimed (assoc :claimed claimed))))

(defn attribution-tags
  "Tags a refusal record carries for the attribution `a` (see
   `resolve-caller`). Pure; never drops the legacy `agent:<claimed>` tag."
  [{:keys [id source claimed]}]
  (cond-> []
    claimed                                    (conj (str "agent:" claimed))
    (and id (#{:verified :transport} source))  (conj (str "agent-session:" id))
    (= :verified source)                       (conj verified-tag)
    (= :args source)                           (conj unverified-tag)))
