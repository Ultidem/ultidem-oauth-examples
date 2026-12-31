# Direct "Sign in with One" via the browser extension — no OAuth redirect,
# with local proof verification.
#
# POST /signin/request mints a v2 presentation request — this
# site's canonical origin, this app's client binding (fetched from the IdP
# with the client credentials, cached), a fresh single-use nonce, and the
# request entries for the facts to ask for (from the sidecar's POST /entries)
# — and remembers it. 503 when the binding or the fact definitions are
# unavailable. The extension shows the user one consent row per requested
# credential, then generates one zero-knowledge proof per credential (plus the
# mandatory identity proof), each bound to the origin, the nonce and the
# request hash.
#
# POST /signin/verify takes the stored request (consuming the nonce) and hands
# {request, presentation, origin} to the verifier sidecar, which runs
# @ultidem/sdk's verifySignInPresentation (see UltidemPresentationVerifier).
# What comes back is this app's pseudonym `sub` and the disclosed values
# (credentials named by fact, values by value name). A disclosed email can link accounts.
#
# Require JSON and the nonce from this browser session.
class SigninController < ApplicationController
  skip_before_action :verify_authenticity_token, only: %i[request_presentation verify]

  before_action do
    head :bad_request unless request.media_type == "application/json"
  end

  # Step 1 — mint the request. Server-side and single-use: a page-built
  # request would prove nothing, since the point is that THIS server knows it
  # asked for this sign-in.
  def request_presentation
    raw = UltidemPresentationVerifier.read_limited(request.body)
    return head :bad_request unless raw && JSON.parse(raw).is_a?(Hash)
    minted = UltidemPresentationRequestStore.mint(
      UltidemPresentationVerifier.origin, UltidemPresentationVerifier::SIGN_IN_FACTS
    )
    session[:presentation] = minted["nonce"]
    render json: { request: minted }
  rescue JSON::ParserError
    head :bad_request
  rescue UltidemPresentationVerifier::SignInUnavailable => e
    puts "presentation request not minted: #{e.message}"
    render json: { error: e.code }, status: :service_unavailable
  end

  # Step 3 — verify the presentation against our stored copy of the request.
  def verify
    # The wire contract's 64 KB presentation ceiling plus envelope slack,
    # enforced on the bytes actually READ rather than on the attacker-authored
    # Content-Length (a chunked body has none anyway). Nothing over the ceiling
    # reaches any cryptography.
    #
    # Rack caveat, stated plainly in the README: Puma has ALREADY buffered this
    # body before the action runs, so unlike the Go/PHP/.NET/Python ports this
    # bounds what the action re-materialises in Ruby and hands to the verifier,
    # not what the server accepted off the socket. A socket-level bound belongs
    # in front of Rails (reverse-proxy client_max_body_size, or a Rack
    # middleware).
    raw = UltidemPresentationVerifier.read_limited(request.body)
    return render json: { verified: false, reason: "PRESENTATION_TOO_LARGE" } if raw.nil?

    body = JSON.parse(raw)
  rescue JSON::ParserError
    head :bad_request
  else
    return head :bad_request unless body.is_a?(Hash)

    # Consume first: whatever happens next, this nonce is spent.
    nonce = session[:presentation]
    stored = UltidemPresentationRequestStore.take(nonce) if nonce && nonce == body["nonce"]
    return render json: { verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" } if stored.nil?

    result = UltidemPresentationVerifier.verify(request: stored, presentation: body["presentation"])
    unless result[:ok]
      # Stable SDK reason codes — fine to log; keep the user-facing message
      # generic.
      puts "direct sign-in rejected: #{result[:reason]}"
      return render json: { verified: false, reason: result[:reason] }
    end

    # `omitted` lists requested entries the user declined or does not hold —
    # indistinguishable by design. Sign-in never depends on them, but anything
    # that DOES (an email-gated feature, an age gate) must check this list (or
    # `credentials`) before proceeding. `ok` alone is not "everything was
    # proven".

    puts "======= Sign in with One, direct (presentation) ======="
    puts "sub          : #{result[:sub]}"
    puts result[:credentials].to_json if ENV["DEBUG_CLAIMS"] == "1"
    session.delete(:presentation)
    reset_session unless session[:user]

    # This IS a sign-in: an app would mint its session here, keyed on `sub`.
    render json: {
      verified: true,
      sub: result[:sub],
      email: result[:email],
      credentials: result[:credentials],
      omitted: result[:omitted]
    }
  end
end
