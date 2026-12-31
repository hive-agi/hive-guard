(ns hive-guard.core.pred.closed-source-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.closed-source :as cs]))

(defn- mkdirs [& parts] (doto (apply io/file parts) (.mkdirs)))

(defn- fixture-home
  "A temp home: PP/hive/hive-mcp (open, EPL) and PP/hive/hive-carto (closed),
   each with a version.edn and a src top namespace dir."
  []
  (let [home (doto (java.io.File/createTempFile "closed-src" "") (.delete) (.mkdirs))
        open (mkdirs home "PP" "hive" "hive-mcp")
        shut (mkdirs home "PP" "hive" "hive-carto")]
    (spit (io/file open "version.edn")
          (pr-str {:lib 'io.github.hive-agi/hive-mcp :license {:name "EPL-2.0"}}))
    (mkdirs open "src" "hive_mcp")
    (mkdirs open "docs")
    (spit (io/file shut "version.edn")
          (pr-str {:lib 'io.github.hive-agi/hive-carto :license {:name "LicenseRef-Proprietary"}}))
    (mkdirs shut "src" "hive_carto")
    (.getPath home)))

(def ^:dynamic *fixture* nil)

(use-fixtures :each
  (fn [t]
    (let [h (fixture-home)]
      (cs/clear-cache!)
      (binding [cs/*home* h *fixture* h]
        (t))
      (cs/clear-cache!))))

(defn- event [tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :tool/name tool :tool/input input})

(deftest licence-classification
  (is (= :closed (cs/license-class {:license {:name "LicenseRef-Proprietary"}})))
  (is (= :open (cs/license-class {:license {:name "AGPL-3.0-or-later"}})))
  (is (nil? (cs/license-class {})))
  (is (nil? (cs/license-class {:license {:name ""}}))))

(deftest repos-are-classified-by-their-own-version-edn
  (is (= :open (:class (cs/repo-class "~/PP/hive/hive-mcp/docs/a.md"))))
  (is (= :closed (:class (cs/repo-class "~/PP/hive/hive-carto/src/x.clj"))))
  (is (nil? (cs/repo-class "/nonexistent/x.md"))))

(deftest the-index-is-derived-from-closed-repos-only
  (let [ix (cs/build-index ["~/PP/hive"])]
    (is (= #{"io.github.hive-agi/hive-carto"} (:coordinates ix)))
    (is (= #{"hive-carto"} (:prefixes ix)))))

(deftest a-prefix-an-open-repo-ships-is-never-closed
  (let [shared (io/file *fixture* "PP" "hive" "hive-carto" "src" "hive_mcp")]
    (.mkdirs shared)
    (is (not (contains? (:prefixes (cs/build-index ["~/PP/hive"])) "hive-mcp")))))

(deftest only-qualified-namespace-use-is-material
  (let [ix {:coordinates #{} :prefixes #{"hive-carto"}}]
    (testing "qualified use hits"
      (doseq [l ["(:require [hive-carto.core :as c])" "(hive-carto.scan/run! x)" "`hive-carto/run`"]]
        (is (seq (cs/line-hits l ix)) l)))
    (testing "a product name in prose does not"
      (doseq [l ["works with hive-carto." "hive-carto, a product" "my-hive-carto.core" "hive-cartography.x"]]
        (is (empty? (cs/line-hits l ix)) l)))))

(deftest allow-lists-exempt-exact-markers
  (let [ix {:coordinates #{"io.github.hive-agi/hive-carto"} :prefixes #{}}
        l  ["io.github.hive-agi/hive-carto {:mvn/version \"1\"}"]]
    (is (seq (cs/leak-hits l ix [])))
    (is (empty? (cs/leak-hits l ix ["io.github.hive-agi/hive-carto"]))))
  (testing "a repo's .hive-guard/closed-allow.edn is honoured"
    (let [f (io/file *fixture* "PP" "hive" "hive-mcp" ".hive-guard" "closed-allow.edn")]
      (io/make-parents f)
      (spit f (pr-str ["hive-carto"]))
      (is (false? (cs/pred-closed-source-leak
                   (event "Write" {:file_path "~/PP/hive/hive-mcp/docs/a.md"
                                   :content "(hive-carto.scan/run! x)"})
                   {}))))))

(deftest only-added-lines-are-judged
  (let [f (io/file *fixture* "PP" "hive" "hive-mcp" "docs" "legacy.md")]
    (spit f "Legacy: (hive-carto.scan/run! x)\n")
    (is (false? (cs/pred-closed-source-leak
                 (event "Edit" {:file_path (.getPath f)
                                :old_string "Legacy: (hive-carto.scan/run! x)\n" :new_string ""})
                 {})))))

(deftest the-detail-names-the-markers
  (let [ev (event "Write" {:file_path "~/PP/hive/hive-mcp/docs/a.md"
                           :content "(hive-carto.scan/run! x)"})]
    (is (re-find #"hive-carto" (cs/leak-detail ev {})))
    (is (contains? (:guard/details (cs/detail-enricher ev)) cs/detail-key))
    (let [bash (event "Bash" {:command "ls"})]
      (is (= bash (cs/detail-enricher bash))))))

(deftest total
  (is (false? (cs/pred-closed-source-leak {} {})))
  (is (false? (cs/pred-closed-source-leak (event "Write" "not a map") {})))
  (is (false? (cs/pred-closed-source-leak (event "Write" {:content "x"}) {}))))

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/closed_source.edn"))))

(deftest the-rule-block-holds-its-own-examples
  (cs/register-preds!)
  (is (contains? (set (match/registered-preds)) :pred/closed-source-leak))
  (let [report (gx/audit rules)]
    (is (= #{:guard/no-closed-source-in-open-repo} (set (map :rule/id rules))))
    (is (= [] (:failed report)) (pr-str (remove #(= :ok (:status %)) (:results report))))))
