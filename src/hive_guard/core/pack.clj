;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pack
  "Signed rule packs: what a pack's signature and its expiry mean for
   enforcement.

   A pack is a map:

     {:pack/id         :pack/acme-shell        ; any value naming the pack
      :pack/version    \"2026.10.17\"
      :pack/expires-at #inst \"2027-01-01\"     ; Date, Instant, epoch ms, or nil
      :pack/rules      [<rule map> ...]
      ...}                                     ; signature fields are the verifier's

   Two rules:

   1. An EXPIRED pack whose signature verifies keeps being enforced. Expiry ends
      updates (the store refuses the pull), never protection. The guard is a
      safety control: failing open on expiry would turn a billing lapse into a
      silent security regression. The expiry is reported, loudly, in the
      receipt and the log.

   2. A pack whose signature does NOT verify is refused, and the pack accepted
      before it stays in force. A bad update never removes protection either.

   Signature checking is a port, not a dependency: the caller passes `:verify`,
   a function of the pack returning truthy when its signature holds. The open
   core carries the semantics; whoever sells the packs carries the keys."
  (:require [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]
            [taoensso.timbre :as log]))

(defn- epoch-ms
  "`t` as epoch milliseconds, or nil when `t` is nil."
  [t]
  (cond
    (nil? t) nil
    (integer? t) (long t)
    (instance? java.util.Date t) (.getTime ^java.util.Date t)
    (instance? java.time.Instant t) (.toEpochMilli ^java.time.Instant t)
    :else (throw (ex-info "a pack time must be a Date, an Instant or epoch ms"
                          {:error :guard/invalid-pack-time :value t}))))

(defn expired?
  "True when `pack` carries an expiry and `now-ms` is at or past it. A pack
   with no `:pack/expires-at` never expires."
  [pack now-ms]
  (let [exp (epoch-ms (:pack/expires-at pack))]
    (boolean (and exp (>= now-ms exp)))))

(defn- verified?
  "True when `verify` accepts `pack`. A verifier that throws has not verified:
   the throw is logged and the pack is treated as unsigned, never as trusted."
  [verify pack]
  (try (boolean (verify pack))
       (catch Exception verifier-failure
         (log/warn verifier-failure "rule pack verifier threw; treating the pack as unverified"
                   {:pack/id (:pack/id pack)})
         false)))

(defn assess
  "The receipt for `pack` at `now-ms` under `verify`.

   `:pack/status` is :current, :expired or :refused. Only :refused stops a
   pack from being enforced; :expired carries a `:pack/warning` saying so."
  [pack verify now-ms]
  (let [base {:pack/id (:pack/id pack)
              :pack/version (:pack/version pack)
              :pack/expires-at (:pack/expires-at pack)}]
    (cond
      (not (verified? verify pack))
      (assoc base
             :pack/status :refused
             :pack/warning (str "rule pack " (pr-str (:pack/id pack))
                                " refused: its signature does not verify"))

      (expired? pack now-ms)
      (assoc base
             :pack/status :expired
             :pack/warning (str "rule pack " (pr-str (:pack/id pack))
                                " expired at " (pr-str (:pack/expires-at pack))
                                "; still enforcing it, but it will receive no updates"
                                " until the subscription is renewed"))

      :else
      (assoc base :pack/status :current))))

(defn accept
  "Offer `candidate` over the pack currently held in `state`.

   `state` is {:pack <accepted pack or nil> :receipt <last receipt>}. A
   refused candidate leaves `:pack` unchanged, so the previously accepted pack
   stays in force; any other candidate, expired or not, replaces it."
  [state candidate verify now-ms]
  (let [receipt (assess candidate verify now-ms)]
    (if (= :refused (:pack/status receipt))
      (assoc state :receipt (assoc receipt :pack/kept (some-> state :pack :pack/id)))
      {:pack candidate :receipt receipt})))

(defn- system-ms [] (System/currentTimeMillis))

(defrecord SignedPackSource [id state verify clock]
  gp/IGuardRuleSource
  (source-id [_] id)
  (load-rules [_]
    (let [{:keys [pack]} @state]
      (if-not pack
        []
        (let [receipt (assess pack verify (clock))]
          (swap! state assoc :receipt receipt)
          (when-let [w (:pack/warning receipt)]
            (log/warn w))
          (if (= :refused (:pack/status receipt))
            ;; Accepted once, refused now: the verifier changed its mind (a
            ;; revoked key). Nothing else was ever accepted, so nothing is kept.
            []
            (mapv gr/guard-rule (:pack/rules pack))))))))

(defn make-pack-source
  "A rule source over signed packs, starting with `pack` when given.

   opts: `:verify` (required) pack -> truthy when the signature holds;
         `:clock`  () -> epoch ms, default the system clock;
         `:id`     the source id, default :source/signed-pack."
  ([opts] (make-pack-source opts nil))
  ([{:keys [verify clock id] :or {clock system-ms id :source/signed-pack}} pack]
   (when-not (fn? verify)
     (throw (ex-info "a signed pack source needs a :verify function"
                     {:error :guard/missing-pack-verifier})))
   (let [src (->SignedPackSource id (atom {:pack nil :receipt nil}) verify clock)]
     (when pack
       (swap! (:state src) accept pack verify (clock)))
     src)))

(defn offer!
  "Offer `pack` to `src` as an update. Returns the receipt. A refused pack
   leaves the previously accepted one in force."
  [src pack]
  (:receipt (swap! (:state src) accept pack (:verify src) ((:clock src)))))

(defn receipt
  "The last receipt `src` produced: what was loaded or refused, and why."
  [src]
  (:receipt @(:state src)))
