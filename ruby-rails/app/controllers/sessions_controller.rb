class SessionsController < ApplicationController
  def create
    auth = request.env["omniauth.auth"]

    # Display-only decode of the ID token payload; the verifier sidecar has
    # already verified its ML-DSA-87 signature during the callback phase
    # (config/initializers/omniauth.rb).
    id_token = auth.dig("credentials", "id_token")
    id_claims = JSON.parse(Base64.urlsafe_decode64(pad(id_token.split(".")[1])))
    userinfo = auth.dig("extra", "raw_info").to_h

    log_ultidem_sign_in(id_claims, userinfo)

    reset_session
    session[:user] = { "id_claims" => id_claims, "userinfo" => userinfo }
    redirect_to "/profile"
  end

  def failure
    page "<h1>Sign-in failed</h1>"
  end

  private

  def pad(base64url)
    base64url + "=" * ((4 - base64url.length % 4) % 4)
  end

  def log_ultidem_sign_in(id_claims, userinfo)
    shown = ->(value) { value.nil? ? "(not shared)" : value }
    # An email claim is only ever released from a valid email-credential proof, so
    # its presence is the verification; there is no email_verified flag.
    puts "================ Sign in with One ================"
    puts "sub          : #{id_claims["sub"]}"
    return unless ENV["DEBUG_CLAIMS"] == "1"
    puts "name         : #{display_name(userinfo)}"
    puts "given_name   : #{shown.call(userinfo["given_name"])}"
    puts "family_name  : #{shown.call(userinfo["family_name"])}"
    puts "email        : #{shown.call(userinfo["email"])}"
    puts "--- full ID token claims ---"
    puts JSON.pretty_generate(id_claims)
    puts "--- userinfo response ---"
    puts JSON.pretty_generate(userinfo)
    puts "================================================="
  end
end
