;; ML-DSA (FIPS 204) post-quantum signatures via OpenSSL 3.5 libcrypto FFI.
(ns mtc.sig.ml-dsa
  "ML-DSA (FIPS 204) key generation, signing and verification, bound to the
  system OpenSSL 3.5 (libcrypto) through jolt.ffi.

  This is the post-quantum signature algorithm Let's Encrypt uses for Merkle
  Tree Certificates (ML-DSA-44/65/87; see their Dec 2026 plans). Keys are
  plain byte arrays in the standard encodings — the public key is X.509
  SubjectPublicKeyInfo (SPKI) DER, the private key PKCS#8 PrivateKeyInfo DER —
  the same bytes (.getEncoded) a JVM ML-DSA provider returns, so they
  interoperate with openssl and the JVM.

  Requires OpenSSL >= 3.5 at runtime (libcrypto.so.3 with ML-DSA support),
  loaded by the :crypto alias's jolt-lang/crypto dependency. Signing is
  hedged (OpenSSL's default): a fresh random seed per signature."
  (:require [jolt.ffi :as ffi]
            [jolt.der :as der]))

;; --- libcrypto bindings -----------------------------------------------------
(ffi/defcfn c-pkey-ctx-new-from-name "EVP_PKEY_CTX_new_from_name" [:pointer :pointer :pointer] :pointer)
(ffi/defcfn c-pkey-keygen-init        "EVP_PKEY_keygen_init"        [:pointer] :int)
(ffi/defcfn c-pkey-keygen             "EVP_PKEY_keygen"             [:pointer :pointer] :int)
(ffi/defcfn c-pkey-ctx-free           "EVP_PKEY_CTX_free"           [:pointer] :void)
(ffi/defcfn c-pkey-free               "EVP_PKEY_free"               [:pointer] :void)
(ffi/defcfn c-md-ctx-new              "EVP_MD_CTX_new"              [] :pointer)
(ffi/defcfn c-md-ctx-free             "EVP_MD_CTX_free"             [:pointer] :void)
(ffi/defcfn c-dgst-sign-init          "EVP_DigestSignInit"          [:pointer :pointer :pointer :pointer :pointer] :int)
(ffi/defcfn c-dgst-sign               "EVP_DigestSign"              [:pointer :pointer :pointer :pointer :size_t] :int)
(ffi/defcfn c-dgst-verify-init        "EVP_DigestVerifyInit"        [:pointer :pointer :pointer :pointer :pointer] :int)
(ffi/defcfn c-dgst-verify             "EVP_DigestVerify"            [:pointer :pointer :size_t :pointer :size_t] :int)
(ffi/defcfn c-i2d-pubkey              "i2d_PUBKEY"                  [:pointer :pointer] :int)
(ffi/defcfn c-d2i-pubkey              "d2i_PUBKEY"                  [:pointer :pointer :long] :pointer)
(ffi/defcfn c-pkey->p8                "EVP_PKEY2PKCS8"              [:pointer] :pointer)
(ffi/defcfn c-i2d-p8                  "i2d_PKCS8_PRIV_KEY_INFO"     [:pointer :pointer] :int)
(ffi/defcfn c-p8-free                 "PKCS8_PRIV_KEY_INFO_free"    [:pointer] :void)
(ffi/defcfn c-d2i-privkey             "d2i_AutoPrivateKey"          [:pointer :pointer :long] :pointer)
(ffi/defcfn c-err-clear               "ERR_clear_error"             [] :void)

;; --- helpers ----------------------------------------------------------------
(def ^:private ptr-size (ffi/sizeof :pointer))

(defn- as-ba [x]
  (if (bytes? x) x (byte-array x)))

(defn- der-out
  "Run an i2d_* encoder over obj and return the DER bytes (two-call: NULL out
  reports the length, then a sized buffer receives the bytes)."
  [i2d-fn obj]
  (let [len (i2d-fn obj ffi/null)]
    (when (<= len 0) (throw (ex-info "DER encode failed" {:len len})))
    (let [buf (ffi/alloc len) holder (ffi/alloc ptr-size)]
      (try
        (ffi/write holder :pointer buf 0)
        (let [n (i2d-fn obj holder)]
          (when (<= n 0) (throw (ex-info "DER encode failed" {:len n})))
          (ffi/read-array buf n))
        (finally (ffi/free buf) (ffi/free holder))))))

(defn- with-der-key
  "Decode DER key bytes with a d2i_* parser, run (f pkey), free the key."
  [d2i-fn der f]
  (let [der (as-ba der) n (alength der)
        buf (ffi/alloc (max 1 n)) holder (ffi/alloc ptr-size)]
    (try
      (ffi/write-array buf der)
      (ffi/write holder :pointer buf 0)
      (let [pkey (d2i-fn ffi/null holder n)]
        (when (ffi/null? pkey)
          (c-err-clear)
          (throw (ex-info "not a valid DER-encoded key" {})))
        (try (f pkey) (finally (c-pkey-free pkey))))
      (finally (ffi/free buf) (ffi/free holder)))))

;; --- variants ---------------------------------------------------------------
(def variants
  "ML-DSA parameter-set name by variant keyword."
  {:44 "ML-DSA-44" :65 "ML-DSA-65" :87 "ML-DSA-87"})

(def oids
  "The NIST ML-DSA algorithm OID by variant keyword (FIPS 204 / NIST CSOR):
  2.16.840.1.101.3.4.3.17 (id-ml-dsa-44), .18 (id-ml-dsa-65), .19 (id-ml-dsa-87)."
  {:44 [2 16 840 1 101 3 4 3 17]
   :65 [2 16 840 1 101 3 4 3 18]
   :87 [2 16 840 1 101 3 4 3 19]})

(defn oid
  "The ML-DSA algorithm OID arcs for a variant (:44 default, :65, :87)."
  [& [variant]]
  (or (oids (or variant :44))
      (throw (ex-info "unknown ML-DSA variant" {:variant variant :known (keys oids)}))))

(defn alg-id
  "The DER AlgorithmIdentifier (SEQUENCE { OID, no params }) for a variant —
  what a TBSCertificateLogEntry's subject-public-key-algorithm field carries."
  [& [variant]]
  (der/encode [:seq [:oid (oid variant)]]))

(defn- alg-name [variant]
  (or (variants (or variant :44))
      (throw (ex-info "unknown ML-DSA variant" {:variant variant :known (keys variants)}))))

;; --- key generation ---------------------------------------------------------
(defn key-pair
  "Generate an ML-DSA key pair. `variant` is :44 (default), :65 or :87.
  Returns {:algorithm name :private pkcs8-der :public spki-der}."
  [& [variant]]
  (let [name (alg-name variant)
        holder (ffi/alloc ptr-size)]
    (ffi/with-c-string [namep name]
      (let [ctx (c-pkey-ctx-new-from-name ffi/null namep ffi/null)]
        (when (ffi/null? ctx)
          (c-err-clear)
          (throw (ex-info (str "unsupported key type " name " (need OpenSSL >= 3.5)") {})))
        (try
          (when (not= 1 (c-pkey-keygen-init ctx))
            (c-err-clear)
            (throw (ex-info "keygen init failed" {:variant variant})))
          (when (not= 1 (c-pkey-keygen ctx holder))
            (c-err-clear)
            (throw (ex-info "keygen failed" {:variant variant})))
          (let [pkey (ffi/read holder :pointer)
                pub-der (der-out c-i2d-pubkey pkey)
                p8 (c-pkey->p8 pkey)
                priv-der (try (der-out c-i2d-p8 p8) (finally (c-p8-free p8)))]
            (c-pkey-free pkey)
            {:algorithm name :private priv-der :public pub-der})
          (finally (c-pkey-ctx-free ctx) (ffi/free holder)))))))

;; --- sign / verify ----------------------------------------------------------
(defn sign
  "Sign `msg` (byte array) with the ML-DSA private key `private-key` (PKCS#8
  DER byte array). `variant` is :44 (default), :65 or :87. Returns the
  signature bytes."
  [variant private-key msg]
  (with-der-key c-d2i-privkey private-key
    (fn [pkey]
      (let [msg (as-ba msg) dn (alength msg)
            ctx (c-md-ctx-new) dp (ffi/alloc (max 1 dn)) lenp (ffi/alloc 8)]
        (try
          (ffi/write-array dp msg)
          (when (not= 1 (c-dgst-sign-init ctx ffi/null ffi/null ffi/null pkey))
            (c-err-clear)
            (throw (ex-info "signature init failed" {:variant variant})))
          (ffi/write lenp :size_t 0 0)
          (when (not= 1 (c-dgst-sign ctx ffi/null lenp dp dn))
            (c-err-clear)
            (throw (ex-info "signature sizing failed" {})))
          (let [sigp (ffi/alloc (ffi/read lenp :size_t))]
            (try
              (when (not= 1 (c-dgst-sign ctx sigp lenp dp dn))
                (c-err-clear)
                (throw (ex-info "signing failed" {})))
              (ffi/read-array sigp (ffi/read lenp :size_t))
              (finally (ffi/free sigp))))
          (finally (c-md-ctx-free ctx) (ffi/free dp) (ffi/free lenp)))))))

(defn verify
  "Verify `sig` over `msg` with the ML-DSA public key `public-key` (SPKI DER
  byte array). `variant` is :44 (default), :65 or :87. Returns boolean."
  [variant public-key msg sig]
  (with-der-key c-d2i-pubkey public-key
    (fn [pkey]
      (let [msg (as-ba msg) sig (as-ba sig) dn (alength msg) sn (alength sig)
            ctx (c-md-ctx-new) dp (ffi/alloc (max 1 dn)) sp (ffi/alloc (max 1 sn))]
        (try
          (ffi/write-array dp msg)
          (ffi/write-array sp sig)
          (when (not= 1 (c-dgst-verify-init ctx ffi/null ffi/null ffi/null pkey))
            (c-err-clear)
            (throw (ex-info "verification init failed" {})))
          (= 1 (c-dgst-verify ctx sp sn dp dn))
          (finally (c-md-ctx-free ctx) (ffi/free dp) (ffi/free sp)))))))

;; --- cosigner seam ----------------------------------------------------------
(defn signer
  "A cosigner-compatible sign fn over ML-DSA: (fn [private-key msg] -> sig).
  private-key is the PKCS#8 DER byte array."
  [& [variant]]
  (fn [private-key msg] (sign variant private-key msg)))

(defn verifier
  "A cosigner-compatible verify fn over ML-DSA:
  (fn [public-key msg sig] -> bool). public-key is the SPKI DER byte array."
  [& [variant]]
  (fn [public-key msg sig] (verify variant public-key msg sig)))

;; --- convenience ------------------------------------------------------------
(defn ml-dsa-44-key-pair [] (key-pair :44))
(defn ml-dsa-65-key-pair [] (key-pair :65))
(defn ml-dsa-87-key-pair [] (key-pair :87))
(defn ml-dsa-44-signer   [] (signer :44))
(defn ml-dsa-65-signer   [] (signer :65))
(defn ml-dsa-87-signer   [] (signer :87))
(defn ml-dsa-44-verifier [] (verifier :44))
(defn ml-dsa-65-verifier [] (verifier :65))
(defn ml-dsa-87-verifier [] (verifier :87))
