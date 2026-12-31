Rails.application.routes.draw do
  root "home#index"
  get "/profile", to: "home#profile"
  post "/logout", to: "home#logout"

  # The button's link: a page that POSTs to /auth/ultidem (see HomeController).
  get "/login", to: "home#login"
  # OmniAuth handles POST /auth/ultidem (the request phase) itself.
  get "/age", to: "age#start"
  get "/age/result", to: "age#result"
  post "/age/request", to: "age#request_presentation"
  post "/age/verify", to: "age#verify"
  get "/auth/ultidem/callback", to: "age#callback",
      constraints: ->(req) { req.GET["state"].to_s.start_with?("age.") }
  get "/auth/ultidem/callback", to: "sessions#create"
  get "/auth/failure", to: "sessions#failure"

  # Direct extension sign-in (anonymous-credential presentation) — CSRF-exempt, see
  # SigninController.
  post "/signin/request", to: "signin#request_presentation"
  post "/signin/verify", to: "signin#verify"
end
