# Fail at BOOT on an APP_BASE_URL Ultidem will mint no pseudonym for.
#
# Every proof in a presentation is bound to this app's canonical origin, and
# the client binding must list it, so a misconfigured origin
# is not a degraded mode — it is a total, silent sign-in failure that first
# shows up as an opaque proof rejection in front of a user. The rule (https,
# or http only for loopback and *.onion) lives in
# UltidemPresentationVerifier.canonical_origin, which raises; touching it here
# turns a bad APP_BASE_URL into a refusal to start.
#
# `to_prepare` rather than the initializer body: autoloading an app/ constant
# during initialization is not supported by Zeitwerk. It still runs before the
# app serves its first request, and the raise aborts boot.
Rails.application.config.to_prepare do
  UltidemPresentationVerifier.origin
end
