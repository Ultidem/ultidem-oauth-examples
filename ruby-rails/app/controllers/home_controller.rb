class HomeController < ApplicationController
  def index
    return redirect_to "/profile" if session[:user]

    # The button is a link to GET /login (below), so that its Inline mode can
    # open the sign-in in a frame on this page.
    page <<~HTML
      <h1>One + Rails</h1>
      <p data-one-signin issuer="#{ERB::Util.html_escape(issuer_origin)}"><a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a></p>
      <hr>
      <h2>Or: sign in directly with the browser extension</h2>
      <p>No redirect. This server mints a presentation request with a
      single-use nonce; the One extension answers with zero-knowledge
      proofs over the credentials it holds, bound to this origin and that
      request; the verifier sidecar checks them offline. The <code>sub</code>
      is the user's pseudonym for this app — the same one the OAuth flow
      yields, and other apps receive different pseudonyms.</p>
      <button id="ext-signin">Sign in with the One extension</button>
      <p id="ext-status" role="status" aria-live="polite"></p>
      <div id="ext-result" aria-live="polite"></div>
      <script src="/extension-signin.js"></script>
      <script src="/one-signin-inline.js" defer></script>
    HTML
  end

  # GET /login, the button's link: a page that makes OmniAuth's POST (see
  # OneSignInStart). Inline mode loads it in a frame on the home page.
  def login
    return redirect_to "/profile" if session[:user]

    same_origin = OneSignInStart.auto_submit?(request.headers["Sec-Fetch-Site"])
    page <<~HTML
      <form id="one-login" method="post" action="/auth/ultidem">
        <input type="hidden" name="authenticity_token" value="#{form_authenticity_token}">
        <button type="submit" class="one-signin"><span class="one-signin__mark" aria-hidden="true"></span>Continue with One</button>
      </form>
      #{same_origin ? '<script>document.getElementById("one-login").submit()</script>' : ""}
    HTML
  end

  def profile
    user = session[:user]
    return redirect_to "/" unless user

    userinfo = user["userinfo"]
    email = userinfo["email"]
    oauth_sub = user["id_claims"]["sub"]
    # An email claim is only ever released from a valid email-credential proof, so
    # its presence IS the verification; there is no email_verified flag. See
    # ../ACCOUNT-VERIFICATION.md.
    email_badge = "<span style='color:green'>(verified by credential)</span>"
    page <<~HTML
      <h1>Signed in</h1>
      <p><strong>#{ERB::Util.html_escape(display_name(userinfo))}</strong>
         #{email ? "&lt;#{ERB::Util.html_escape(email)}&gt; #{email_badge}" : ""}</p>
      <h2>ID token claims</h2>
      <pre>#{ERB::Util.html_escape(JSON.pretty_generate(user["id_claims"]))}</pre>
      <h2>Userinfo</h2>
      <pre>#{ERB::Util.html_escape(JSON.pretty_generate(userinfo))}</pre>
      <hr>
      <h2>Same subject, no redirect</h2>
      <p>Your OAuth <code>sub</code> is <code>#{ERB::Util.html_escape(oauth_sub)}</code>.
      Sign in again with the browser extension directly — a fresh
      presentation, verified offline, bound to this request — and watch the same <code>sub</code> come back. A match is
      also a live possession proof: the holder of this pseudonym is present
      right now (the step-up / recovery primitive).</p>
      <button id="ext-signin" data-oauth-sub="#{ERB::Util.html_escape(oauth_sub)}">Prove it's the same subject</button>
      <p id="ext-status" role="status" aria-live="polite"></p>
      <div id="ext-result" aria-live="polite"></div>
      <script src="/extension-signin.js"></script>
      <hr>
      <one-age></one-age>
      <script src="/age.js" defer></script>
      <form method="post" action="/logout">
        <input type="hidden" name="authenticity_token" value="#{form_authenticity_token}">
        <button>Log out</button>
      </form>
    HTML
  end

  def logout
    # Ultidem is sessionless — logout is purely local to this app.
    reset_session
    redirect_to "/"
  end
end
