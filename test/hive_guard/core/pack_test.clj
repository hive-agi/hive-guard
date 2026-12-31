;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pack-test
  "Signed rule packs: an expired pack is still enforced, a pack that does not
   verify is refused, and a refused update never removes the pack before it.
   Decision 2026-10-17, an earlier bug report."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-spi.guard.ports :as gp]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.pack :as pack]))

(def ^:private t0 1792000000000)
(def ^:private day (* 24 60 60 1000))

(defn- bash-event [command]
  {:guard/phase :pre-tool
   :guard/harness :claude-code
   :tool/name "Bash"
   :tool/input {:command command}})

(defn- signed-pack [id expires-at]
  {:pack/id id
   :pack/version "1"
   :pack/expires-at expires-at
   :pack/signature :good
   :pack/rules [{:rule/id :t/deny-rm :rule/phases #{:pre-tool}
                 :rule/match {:match/tool "Bash" :match/input-pattern "rm -rf"}
                 :rule/verdict :deny :rule/reason "denied by pack"}]})

(defn- verify [p] (= :good (:pack/signature p)))

(defn- source-at [now p]
  (pack/make-pack-source {:verify verify :clock (constantly now)} p))

(deftest an-expired-pack-is-still-enforced
  (let [src (source-at (+ t0 (* 30 day)) (signed-pack :pack/a t0))
        rules (gp/load-rules src)]
    (testing "its rules load"
      (is (= [:t/deny-rm] (mapv :rule/id rules))))
    (testing "and fire"
      (is (= :deny (:guard/verdict (engine/decide rules (bash-event "rm -rf /tmp/x")))))
      (let [g (engine/make-guard [src])]
        (is (= :deny (:guard/verdict (gp/evaluate g (bash-event "rm -rf /tmp/x")))))))
    (testing "and the receipt says it expired"
      (let [r (pack/receipt src)]
        (is (= :expired (:pack/status r)))
        (is (str/includes? (:pack/warning r) "expired"))
        (is (str/includes? (:pack/warning r) "still enforcing"))))))

(deftest expiry-is-inclusive-and-optional
  (is (pack/expired? {:pack/expires-at t0} t0))
  (is (not (pack/expired? {:pack/expires-at t0} (dec t0))))
  (is (pack/expired? {:pack/expires-at (java.util.Date. t0)} (inc t0)))
  (is (pack/expired? {:pack/expires-at (java.time.Instant/ofEpochMilli t0)} (inc t0)))
  (is (not (pack/expired? {} Long/MAX_VALUE))))

(deftest a-current-pack-loads-without-a-warning
  (let [src (source-at t0 (signed-pack :pack/a (+ t0 day)))]
    (is (= [:t/deny-rm] (mapv :rule/id (gp/load-rules src))))
    (is (= :current (:pack/status (pack/receipt src))))
    (is (nil? (:pack/warning (pack/receipt src))))))

(deftest a-pack-that-does-not-verify-never-replaces-the-one-in-force
  (let [src (source-at (+ t0 (* 30 day)) (signed-pack :pack/a t0))
        forged (assoc (signed-pack :pack/b nil)
                      :pack/signature :forged
                      :pack/rules [])
        r (pack/offer! src forged)]
    (is (= :refused (:pack/status r)))
    (is (= :pack/a (:pack/kept r)))
    (testing "the expired but signed pack is still the one enforced"
      (is (= [:t/deny-rm] (mapv :rule/id (gp/load-rules src)))))))

(deftest an-unverified-first-pack-loads-nothing
  (let [src (source-at t0 (assoc (signed-pack :pack/a nil) :pack/signature :forged))]
    (is (= [] (gp/load-rules src)))
    (is (= :refused (:pack/status (pack/receipt src))))))

(deftest a-verifier-that-throws-has-not-verified
  (let [src (pack/make-pack-source {:verify (fn [_] (throw (ex-info "no key" {})))
                                    :clock (constantly t0)}
                                   (signed-pack :pack/a nil))]
    (is (= [] (gp/load-rules src)))
    (is (= :refused (:pack/status (pack/receipt src))))))

(deftest a-signed-update-replaces-even-when-expired
  (let [src (source-at (+ t0 (* 30 day)) (signed-pack :pack/a t0))
        newer (assoc (signed-pack :pack/b (+ t0 day))
                     :pack/rules [{:rule/id :t/warn-ls :rule/phases #{:pre-tool}
                                   :rule/match {:match/tool "Bash" :match/input-pattern "ls"}
                                   :rule/verdict :warn :rule/reason "warned"}])]
    (is (= :expired (:pack/status (pack/offer! src newer))))
    (is (= [:t/warn-ls] (mapv :rule/id (gp/load-rules src))))))

(deftest a-source-needs-a-verifier
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"verify"
                        (pack/make-pack-source {} nil))))
