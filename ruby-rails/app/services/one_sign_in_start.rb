# GET /login (HomeController#login) is the Sign in with One button's link.
# OmniAuth starts a sign-in only from a POST with a CSRF token, so that a link
# on another site cannot start one here. /login makes that POST on its own only
# when the browser says the request came from this app's own pages:
# Sec-Fetch-Site: same-origin, which another site cannot make a browser send.
# Otherwise it shows a button to press.
module OneSignInStart
  def self.auto_submit?(sec_fetch_site)
    sec_fetch_site == "same-origin"
  end
end
