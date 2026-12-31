# Minimal Rails app — no database, no asset pipeline, just enough for the
# OmniAuth OpenID Connect flow. In a real project you'd keep your normal app
# and copy the OmniAuth initializer, its strategy module and the controllers.
require_relative "boot"
require_relative "session_lock"

require "rails"
require "action_controller/railtie"

Bundler.require(*Rails.groups)

class RejectJsonForms
  def initialize(app)
    @app = app
  end

  def call(env)
    request = Rack::Request.new(env)
    if request.post? && %w[/auth/ultidem /logout].include?(request.path) && request.media_type == "application/json"
      return [415, {}, []]
    end
    @app.call(env)
  end
end

module UltidemExample
  class Application < Rails::Application
    config.load_defaults 8.1
    config.eager_load = false
    config.consider_all_requests_local = false
    config.hosts.clear
    secret = ENV["SESSION_SECRET"].to_s.strip
    abort "Generate SESSION_SECRET with openssl rand -hex 32" if secret.empty? || %w[change-me dev-only-change-me].include?(secret)
    config.secret_key_base = secret
    config.filter_parameters += [:presentation, :email, :name, :code]
    # Keep proofs and pending requests on the server. Lock across both
    # session load and commit, including logout and the OmniAuth callback.
    config.middleware.insert_before 0, SessionLock
    config.cache_store = :memory_store
    config.session_store :cache_store, key: "_ultidem_example", httponly: true,
      same_site: :lax, secure: ENV["APP_BASE_URL"].to_s.start_with?("https:")
    # OmniAuth starts only from Rails' CSRF-protected form.
    config.middleware.insert_before 0, RejectJsonForms
    config.logger = Logger.new($stdout)
  end
end
