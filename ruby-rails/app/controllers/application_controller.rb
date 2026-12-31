class ApplicationController < ActionController::Base
  private

  # The `name` claim is optional — compose it from given/family when absent.
  def display_name(claims)
    return claims["name"] if claims["name"].present?

    composed = [claims["given_name"], claims["family_name"]].compact.join(" ")
    composed.presence || "(no name shared)"
  end

  # The provider's origin, for the button's Inline mode (one-signin-inline.js):
  # the sign-in page in the frame is obeyed only when it comes from here.
  def issuer_origin
    uri = URI.parse(ENV.fetch("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com"))
    "#{uri.scheme}://#{uri.host}#{uri.port == uri.default_port ? "" : ":#{uri.port}"}"
  end

  def page(body)
    render html: <<~HTML.html_safe
      <!doctype html><meta charset="utf-8"><title>One Rails example</title><link rel="stylesheet" href="/one-signin.css">
      <body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">
      #{body}
      </body>
    HTML
  end
end
