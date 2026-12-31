# The demo uses a single Puma process and Rails' in-memory cache.
# A bounded pool keeps the same session on the same mutex.
class SessionLock
  def initialize(app)
    @app = app
    @locks = Array.new(256) { Mutex.new }
  end

  def call(env)
    id = Rack::Request.new(env).cookies["_ultidem_example"]
    return @app.call(env) unless id

    @locks[id.hash % @locks.size].synchronize { @app.call(env) }
  end
end
