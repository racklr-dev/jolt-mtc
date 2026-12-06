;; Post-quantum Merkle Tree Certificate end-to-end, the shape of Let's
;; Encrypt's Dec 2026 rollout: an ML-DSA-44 CA cosigner and an ML-DSA-44
;; end-entity key, issuing both a standalone and a landmark-relative MTC,
;; then verifying each with a relying party. Every signature is real ML-DSA
;; (FIPS 204) through OpenSSL 3.5, not a stub.
;;
;; Run: cd mtc && JOLT_SKIP_MIN_VERSION=1 jolt -A:crypto run examples/ml_dsa_letsencrypt.clj
(ns mtc.example.ml-dsa-letsencrypt
  (:require [jolt.der :as der]
            [jolt.x509 :as x]
            [jolt.sha256 :as sha]
            [mtc.entry :as entry]
            [mtc.log :as log]
            [mtc.certificate :as cert]
            [mtc.cosigner :as cos]
            [mtc.relying-party :as rp]
            [mtc.sig.ml-dsa :as ml]
            [mtc.acme :as acme]))

(defn hex [b] (apply str (map (fn [x] (format "%02x" (bit-and x 0xff))) b)))
(defn check [label got]
  (println (str "  " label ": " (if got "ok" "FAIL")))
  (when-not got (System/exit 1)))

(def ca-id [32473 1])
(def cn-oid [2 5 4 3])
;; The MTC proof signature algorithm id-alg-mtcProof (1.3.6.1.5.5.7.6.67), as
;; opposed to the end-entity SPKI algorithm (ML-DSA) — they are different fields.
(def mtc-sig-alg (der/encode [:seq [:oid [1 3 6 1 5 5 7 6 67]]]))

(println "== Post-quantum Merkle Tree Certificate (ML-DSA-44) ==")
(println (str "ML-DSA-44 algorithm OID: " (clojure.string/join "." (ml/oid :44))))

;; --- keys: ML-DSA-44 CA cosigner + ML-DSA-44 end entity ---------------------
(let [client-kp (ml/key-pair :44)
      ca-kp (ml/key-pair :44)
      spki (:public client-kp)                     ; SPKI DER, hashed into the entry
      spki-hash (sha/digest spki)
      issuer (x/encode-trust-anchor-name ca-id)
      validity (x/encode-validity [:utc "240101000000Z"] [:utc "260101000000Z"])
      subject (x/encode-name [[[cn-oid [:utf8 "pq.example.com"]]]])
      tbs {:version 2 :issuer issuer :validity validity :subject subject
           :subject-public-key-algorithm (ml/alg-id :44)
           :subject-public-key-info-hash spki-hash}
      entry-bytes (entry/encode-mtc-log-entry [] entry/tbs-cert-entry
                    (entry/encode-tbs-cert-log-entry-fields tbs))
      L (log/append! (log/new-log 1) entry-bytes)
      serial (cert/serial-number 1 0)
      proof (log/inclusion-proof L 0 1 0)
      cst {:cosigner-name (cos/trust-anchor-name ca-id)
           :timestamp 0
           :log-origin (cos/trust-anchor-name (rp/log-id ca-id 1))
           :start 0 :end 1
           :subtree-hash (log/root-hash L)}
      cosig (cos/sign (ml/signer :44) (:private ca-kp) cst)
      mtc-proof {:extensions [] :start 0 :end 1
                 :inclusion-proof proof
                 :signatures [{:cosigner-id (cos/cosigner-id-bytes ca-id)
                               :signature cosig}]}
      cert-der (der/encode
                 [:seq
                  [:raw (der/encode [:seq [:ctx 0 [:int 2]] [:int serial]
                                             [:raw mtc-sig-alg] [:raw issuer]
                                             [:raw validity] [:raw subject] [:raw spki]])]
                  [:raw mtc-sig-alg]
                  [:bitstring (cert/encode-mtc-proof mtc-proof)]])]

  (println (str "CA cosigner public key (ML-DSA-44 SPKI): " (alength (:public ca-kp)) " bytes"))
  (println (str "end-entity public key  (ML-DSA-44 SPKI): " (alength spki) " bytes"))
  (println (str "cosignature size:                       " (alength cosig) " bytes"))
  (println (str "log root hash:                          " (hex (log/root-hash L))))

  ;; The ML-DSA cosignature over the subtree verifies (RFC 5.3).
  (check "ML-DSA cosignature verifies"
         (cos/verify (ml/verifier :44) (:public ca-kp) cst cosig))

  ;; --- relying party verifies the standalone certificate (RFC 7) ------------
  (def config {:ca-id ca-id
               :trusted-subtrees []
               :cosigner-verifiers [{:cosigner-id ca-id
                                     :public-key (:public ca-kp)
                                     :verify-fn (ml/verifier :44)}]
               :cosigner-policy (fn [ids] (some #{ca-id} ids))
               :revoked-ranges []})
  (check "standalone certificate verifies"
         (rp/verify config serial mtc-proof entry-bytes))
  (check "tampered entry rejected"
         (not (rp/verify config serial mtc-proof (entry/encode-mtc-log-entry [] entry/tbs-cert-entry
                                                   (entry/encode-tbs-cert-log-entry-fields
                                                     (assoc tbs :subject (x/encode-name [[[cn-oid [:utf8 "evil.example.com"]]]])))))))

  ;; --- landmark-relative certificate (RFC 6.4 / 9): no per-cert cosignature --
  ;; the relying party trusts a predistributed subtree and verifies inclusion.
  (println)
  (println "== landmark-relative certificate (predistributed subtree, no cosignature) ==")
  (def landmark-config (assoc config
                              :trusted-subtrees [{:log-number 1 :start 0 :end 1
                                                  :hash (log/root-hash L)}]
                              :cosigner-verifiers []))
  (def landmark-proof (assoc mtc-proof :signatures []))
  (check "landmark-relative certificate verifies"
         (rp/verify landmark-config serial landmark-proof entry-bytes))
  (check "landmark-relative wrong subtree rejected"
         (not (rp/verify (assoc landmark-config :trusted-subtrees
                                [{:log-number 1 :start 0 :end 1 :hash (byte-array 32)}])
                         serial landmark-proof entry-bytes)))

  ;; --- ACME: the client requests the ML-DSA profile (Let's Encrypt Dec 2026) -
  (println)
  (println "== ACME profile selection ==")
  (println (str "newOrder payload: " (acme/new-order-with-profile "ml-dsa-44")))
  (println (str "profile field:    " acme/profile-field))

  (println "\nAll ML-DSA MTC example checks passed"))
