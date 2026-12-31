# Ultidem is a standard OIDC provider: discovery + authorization_code + PKCE.
# The openid_connect gem resolves all endpoints from the issuer's discovery
# document. Ultidem signs the ID token with ML-DSA-87, which the
# gem's JOSE layer does not verify, so its decode step is replaced below: the
# verifier sidecar checks the signature against the provider JWKS, and the
# gem then checks issuer, audience, nonce and expiry as usual. There is no
# ES256 or RS256 fallback.
require_relative "../ultidem_sidecar_id_token"

# Never redirect with provider errors in the query or raise a debug page.
OmniAuth.config.on_failure = ->(_env) { Rack::Response.new([], 302, "location" => "/auth/failure").finish }

OmniAuth::Strategies::OpenIDConnect.prepend(UltidemSidecarIdToken)

# Discovery is https-only by default. Allow http only when the issuer itself is
# http:// (a locally-run IdP) — never in production.
if ENV.fetch("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com").start_with?("http://")
  SWD.url_builder = URI::HTTP
  WebFinger.url_builder = URI::HTTP
end

Rails.application.config.x.ultidem_oidc = {
  issuer: ENV.fetch("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com"),
  discovery: true,
  response_type: :code,
  pkce: true,
  client_options: {
    identifier: ENV["ULTIDEM_CLIENT_ID"],
    secret: ENV["ULTIDEM_CLIENT_SECRET"],
    redirect_uri: "#{ENV.fetch("APP_BASE_URL", "http://localhost:4010")}/auth/ultidem/callback"
  }
}

Rails.application.config.middleware.use OmniAuth::Builder do
  provider :openid_connect, **Rails.application.config.x.ultidem_oidc,
           name: :ultidem, scope: %i[openid profile email]
end
