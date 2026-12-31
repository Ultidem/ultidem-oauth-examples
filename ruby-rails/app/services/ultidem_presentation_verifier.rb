require "net/http"
require "uri"
require "json"
require "base64"

# The relying party's half of the direct sign-in.
#
# A direct sign-in is an anonymous-credential PRESENTATION: the user's One
# extension proves in zero knowledge that it holds credentials Ultidem issued,
# bound to this site's origin, to a server-minted single-use nonce and to the
# exact request, and discloses only what the request asked for. The subject
# this site receives is a pseudonym for this app's OAuth CLIENT
# (`sub = "nym_…"`) — the same value the OAuth redirect flow yields, and
# different for each registered client.
#
# The request is v2: this site's origin, its CLIENT BINDING (a
# JWS the IdP signs listing this client's origins — ClientBindingCache), a
# fresh nonce, and request entries naming facts by the digest of their
# definition document.
#
# The local sidecar uses the Node SDK for both steps. POST /entries maps
# fact names to signed slots. POST /verify checks the proofs against the
# saved request and trusted issuer keys. Keep the sidecar private.
module UltidemPresentationVerifier
  # What the direct sign-in asks for beyond the (implicit) identity credential.
  # `identity:core` is always proven and never listed. Facts are named by their
  # published definition's `name` and value names; the sidecar's /entries
  # turns them into the wire form (fact IDs + slot names). `disclose: []`
  # would prove a verified email exists without learning it; `maxAgeDays` also
  # discloses the month the address was verified and bounds its age. An age
  # threshold is { "fact" => "age", "disclose" => ["over_18"] }, a citizenship
  # { "fact" => "citizen_gb", "disclose" => ["citizen"] }.
  SIGN_IN_FACTS = [
    { "fact" => "email", "disclose" => ["email"], "maxAgeDays" => 365 }
  ].freeze

  # The presentation request wire version this app mints.
  PRESENTATION_VERSION = 2

  # A request could not be minted. `code` is the JSON error to answer with a
  # 503: "client_binding_unavailable" or "fact_definitions_unavailable".
  class SignInUnavailable < StandardError
    attr_reader :code

    def initialize(code, detail = nil)
      super(detail ? "#{code}: #{detail}" : code)
      @code = code
    end
  end

  # This app's client binding, the request's `client` member.
  #
  # Subjects are keyed on the OAuth client, not the origin, so the request
  # names the client, and the extension refuses a client whose binding — a JWS
  # the IdP signs listing the client's origins — does not list the page's
  # origin. Fetched from {issuer}/api/oauth/client-binding with the client
  # credentials (HTTP Basic, like the token endpoint) and cached until an hour
  # before it expires; a refresh that fails keeps serving the cached binding
  # while it is still valid. The signature is checked by the extension and the
  # verifier; here it is only decoded, to read `exp` and to catch a
  # misconfigured issuer at the first sign-in.
  class ClientBindingCache
    def initialize(issuer:, client_id:, client_secret:)
      @issuer = issuer.sub(%r{/+\z}, "")
      @client_id = client_id
      @client_secret = client_secret
      @mutex = Mutex.new
      @cached = nil # [client, expires_at]
    end

    # { "issuer", "id", "binding" }; raises SignInUnavailable.
    def client
      now = Time.now.to_i
      @mutex.synchronize do
        return @cached[0] if @cached && @cached[1] - 3600 > now

        begin
          @cached = fetch_binding
        rescue SignInUnavailable
          return @cached[0] if @cached && @cached[1] - 60 > now

          raise
        end
        @cached[0]
      end
    end

    private

    def fetch_binding
      uri = URI("#{@issuer}/api/oauth/client-binding")
      req = Net::HTTP::Get.new(uri, "Accept" => "application/json")
      req.basic_auth(@client_id, @client_secret)
      res = begin
        Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                        open_timeout: 10, read_timeout: 10) { |http| http.request(req) }
      rescue StandardError => e
        raise SignInUnavailable.new("client_binding_unavailable", "client binding fetch failed: #{e.message}")
      end
      unless res.is_a?(Net::HTTPSuccess)
        raise SignInUnavailable.new("client_binding_unavailable", "client binding fetch failed (HTTP #{res.code})")
      end

      binding = (JSON.parse(res.body)["binding"] rescue nil)
      parts = binding.is_a?(String) ? binding.split(".") : []
      payload = parts.length == 3 ? (JSON.parse(Base64.urlsafe_decode64(parts[1])) rescue nil) : nil
      unless payload.is_a?(Hash) && payload["sub"] == @client_id && payload["exp"].is_a?(Integer)
        raise SignInUnavailable.new("client_binding_unavailable", "client binding invalid")
      end
      unless payload["iss"] == @issuer
        raise SignInUnavailable.new("client_binding_unavailable",
                                    "client binding names issuer #{payload['iss']}, expected #{@issuer} — check ULTIDEM_ISSUER_URI")
      end

      [{ "issuer" => @issuer, "id" => @client_id, "binding" => binding }, payload["exp"]]
    end
  end

  # Wire-contract ceiling for a presentation body (64 KB) plus envelope slack.
  PRESENTATION_BODY_LIMIT = 80 * 1024

  # The verifier sidecar (../verifier-sidecar): loopback or compose-internal
  # only — it is this app's trust root for the direct sign-in.
  VERIFIER_URL = ENV.fetch("ULTIDEM_VERIFIER_URL", "http://127.0.0.1:4100").sub(%r{/+\z}, "")

  module_function

  LOOPBACK_HOSTS = %w[localhost 127.0.0.1 ::1].freeze

  # scheme://host[:port], lowercased, no path, no credentials — the origin the
  # proof is bound to. Must byte-match the page's
  # window.location.origin.
  #
  # https, or http ONLY for loopback (localhost, 127.0.0.1, [::1]) and *.onion:
  # the same rule as the SDK's canonicalOrigin and the IdP's
  # origin policy. Ultidem mints no pseudonym for
  # http://app.example.com, so a site configured that way must fail HERE, at
  # boot, rather than at its users' first sign-in.
  def canonical_origin(base_url)
    uri = begin
      URI.parse(base_url)
    rescue URI::InvalidURIError
      nil
    end
    unless uri && %w[http https].include?(uri.scheme) && uri.host.to_s != "" &&
           uri.userinfo.nil?
      raise ArgumentError, "APP_BASE_URL is not an origin: #{base_url}"
    end

    # URI keeps the brackets on an IPv6 literal, which is what an origin wants;
    # compare the bare form against the loopback set.
    host = uri.host.downcase
    bare = host.delete_prefix("[").delete_suffix("]")
    if uri.scheme == "http" && !LOOPBACK_HOSTS.include?(bare) && !host.end_with?(".onion")
      raise ArgumentError,
            "APP_BASE_URL must be https; http is accepted only for loopback and .onion: #{base_url}"
    end

    origin = "#{uri.scheme}://#{host}"
    uri.port == uri.default_port ? origin : "#{origin}:#{uri.port}"
  end

  # Read a request body, stopping at the first byte past `limit` and returning
  # nil then.
  #
  # The ceiling has to be enforced on the bytes actually READ. Content-Length is
  # attacker-authored and a chunked body has none, so trusting the header bounds
  # nothing; and `body.read` with no argument has already spent the memory the
  # ceiling exists to protect by the time you could measure it. This is the
  # io.LimitReader contract from the Go example.
  #
  # What it does NOT bound, in a Rack app: what the server accepted. Puma has
  # already read and buffered the request body before the action runs, so this
  # bounds re-materialisation and what gets handed to the verifier. See the
  # README's note; a socket-level bound belongs in front of Rails.
  def read_limited(io, limit = PRESENTATION_BODY_LIMIT)
    body = String.new(encoding: Encoding::BINARY)
    while body.bytesize <= limit
      # One byte past the unused budget: reading it is what proves the body is
      # over the limit.
      chunk = io.read(limit - body.bytesize + 1)
      return body.force_encoding(Encoding::UTF_8) if chunk.nil? || chunk.empty?

      body << chunk.b
    end
    nil
  end

  # This app's canonical site origin.
  def origin
    @origin ||= canonical_origin(ENV.fetch("APP_BASE_URL", "http://localhost:4010"))
  end

  # This app's client binding cache (one per process).
  def bindings
    @bindings ||= ClientBindingCache.new(
      issuer: ENV.fetch("ULTIDEM_ISSUER_URI", "https://oauth.ultidem.com"),
      client_id: ENV.fetch("ULTIDEM_CLIENT_ID", ""),
      client_secret: ENV.fetch("ULTIDEM_CLIENT_SECRET", "")
    )
  end

  # The `credentials` of a request, from fact names: POST /entries to the
  # sidecar, which resolves each name against the published definitions (each
  # rehashed to its ID). Raises SignInUnavailable when the sidecar cannot
  # answer or does not know a fact.
  def request_entries(facts)
    data = post_json("/entries", "entries" => facts)
    raise SignInUnavailable.new("fact_definitions_unavailable", "verifier sidecar unreachable") unless data.is_a?(Hash)
    unless data["ok"] == true && data["credentials"].is_a?(Array)
      raise SignInUnavailable.new("fact_definitions_unavailable", [data["reason"], data["fact"]].compact.join(" "))
    end

    data["credentials"]
  end

  # Verify one presentation against the request THIS server minted for it.
  #
  # POSTs { request, presentation, origin } to the verifier sidecar, which runs
  # @ultidem/sdk's verifySignInPresentation. Returns
  # { ok: true, sub:, assurance:, email:, credentials:, omitted: } or
  # { ok: false, reason: } with the SDK's stable reason code (log it; show the
  # user one generic failure). Any transport failure is VERIFIER_UNAVAILABLE —
  # fail closed, never accept a sign-in the verifier did not confirm.
  #
  # Each credential carries its definition's `name` and `label` and its
  # disclosed values keyed by value name (`email`, `over_18`); `email` is the
  # `email` fact's value, or nil.
  #
  # `omitted` lists requested entries (each as its accept-set of fact IDs)
  # with NO proof in the presentation: the user declined them or does not hold
  # them, indistinguishable by design. Not a failure — but anything that
  # depended on a requested credential MUST check this list (or
  # `credentials`) before granting it.
  def verify(request:, presentation:)
    data = post_json("/verify", "request" => request, "presentation" => presentation, "origin" => origin)
    return { ok: false, reason: "VERIFIER_UNAVAILABLE" } unless data.is_a?(Hash)
    return { ok: false, reason: data["reason"].to_s.presence || "INVALID_PROOF" } unless data["ok"] == true && data["sub"].is_a?(String)

    {
      ok: true,
      sub: data["sub"],
      assurance: data["assurance"],
      email: data["email"].is_a?(String) ? data["email"] : nil,
      credentials: data["credentials"].is_a?(Array) ? data["credentials"] : [],
      omitted: data["omitted"].is_a?(Array) ? data["omitted"] : []
    }
  end

  # One of the IdP's tokens, checked through the sidecar's /token. Ultidem
  # signs them with ML-DSA-87 (`alg: "ML-DSA-87"`) and nothing
  # classical beside it, which the openid_connect gem's JOSE layer does not
  # verify; the sidecar checks the signature against the IdP's JWKS with
  # @ultidem/sdk, and the issuer, `audience` and expiry. Returns
  # { ok: true, claims: } or { ok: false, reason: }; any transport failure is
  # VERIFIER_UNAVAILABLE.
  def verify_token(token, audience:, typ: "JWT")
    return { ok: false, reason: "TOKEN_MALFORMED" } unless token.is_a?(String) && !token.empty?

    data = post_json("/token", "token" => token, "audience" => audience, "typ" => typ)
    return { ok: false, reason: "VERIFIER_UNAVAILABLE" } unless data.is_a?(Hash)
    return { ok: false, reason: data["reason"].to_s.presence || "TOKEN_SIGNATURE_INVALID" } unless data["ok"] == true && data["claims"].is_a?(Hash)

    { ok: true, claims: data["claims"] }
  end

  # POST JSON to the sidecar; the parsed object, or nil on any transport or
  # HTTP failure.
  def post_json(path, body)
    uri = URI("#{VERIFIER_URL}#{path}")
    req = Net::HTTP::Post.new(uri, "Content-Type" => "application/json")
    req.body = JSON.generate(body)
    res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                          open_timeout: 10, read_timeout: 10) { |http| http.request(req) }
    res.is_a?(Net::HTTPSuccess) ? JSON.parse(res.body) : nil
  rescue StandardError
    nil
  end
end
