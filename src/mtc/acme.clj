;; RFC 9 — ACME integration.
(ns mtc.acme
  "RFC Section 9: using Merkle Tree Certificates with ACME.

  The ACME server serves the standalone certificate at the order's
  certificate URL, and advertises the landmark-relative certificate through
  an 'acme-optional-alternate' link relation (RFC 9.1), returning HTTP 202
  with Retry-After until the next landmark is allocated (RFC 9.2).

  The wire content types and link relation are constants; the
  CertificatePropertyList structure itself is defined in the
  trust-anchor-ids draft, not here."
  (:require [mtc.iana :as iana]
            [clojure.data.json :as json]))

(def link-relation
  "The 'acme-optional-alternate' link relation (RFC 9.1)."
  iana/link-relation-acme-optional-alternate)

(def content-type
  "application/pem-certificate-chain-with-properties (RFC 9.2)."
  iana/content-type-pem-cert-chain-with-properties)

;; --- ACME profiles (Let's Encrypt Dec 2026) ---------------------------------
;; Let's Encrypt's post-quantum rollout asks ACME clients to "add support for
;; profiles". A profile is a named certificate configuration (key algorithm,
;; key size, whether the certificate is an MTC, ...) that the client selects by
;; name in its newOrder request. The server advertises the profiles it offers
;; in its directory under meta.profiles, and echoes the chosen one back on the
;; order object under "profile" (draft-aaron-acme-profiles).

(def profile-field
  "The newOrder / order field that names the requested profile."
  "profile")

(def profiles-meta
  "The directory meta key that maps profile names to their descriptions."
  "profiles")

(defn new-order-with-profile
  "A newOrder payload selecting `profile` (e.g. \"ml-dsa-44\")."
  [profile]
  (json/write-str {profile-field profile}))
