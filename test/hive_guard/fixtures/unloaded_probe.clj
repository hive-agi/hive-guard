(ns hive-guard.fixtures.unloaded-probe
  "On the test classpath and never required: stands in for a host namespace
   (hive-mcp.swarm.datascript) that the live roster must not load.")

(defn get-all-slaves [] [{:slave/id "probe" :slave/status :working :slave/parent nil}])
