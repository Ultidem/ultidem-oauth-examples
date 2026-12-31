# Tests for UltidemPresentationVerifier and the request store: the
# canonical-origin rule (https, or http only for loopback and .onion), the
# presentation-body ceiling (enforced on the bytes actually READ), the client
# binding cache, the sidecar calls, and the v2 request the store mints.
# Network calls are stubbed; the end-to-end round-trip against a real sidecar
# is ../verifier-sidecar/e2e.mjs (CI).
#
# Deliberately loads the services on their own — no Rails boot needed. Run:
# `bundle exec ruby test/ultidem_presentation_verifier_test.rb`.

require "minitest/autorun"
require "minitest/mock"
require "stringio"
require "omniauth_openid_connect"
require "active_support/core_ext/hash/indifferent_access"
require_relative "../config/ultidem_sidecar_id_token"
require "active_support/core_ext/object/blank"
require_relative "../app/services/ultidem_presentation_verifier"
require_relative "../app/services/ultidem_presentation_request_store"

# A stream that hands back short reads, the way a socket does — so the limit
# cannot quietly depend on one read returning the whole body.
class ChunkedIO
  attr_reader :consumed

  def initialize(data, chunk)
    @io = StringIO.new(data)
    @chunk = chunk
    @consumed = 0
  end

  def read(size = nil)
    out = @io.read(size.nil? ? nil : [size, @chunk].min)
    @consumed += out.bytesize if out
    out
  end
end

class CanonicalOriginTest < Minitest::Test
  # Plain http anywhere but loopback and .onion earns no Ultidem pseudonym, so
  # a site configured that way must fail at boot, not at the first sign-in.
  def origin(base_url)
    UltidemPresentationVerifier.canonical_origin(base_url)
  end

  def test_https_origins
    assert_equal "https://app.example.com", origin("https://App.Example.com/x")
    assert_equal "https://app.example.com", origin("https://app.example.com:443/")
    assert_equal "https://app.example.com:8443", origin("https://app.example.com:8443")
  end

  def test_http_allowed_for_loopback_and_onion
    assert_equal "http://localhost:4010", origin("http://localhost:4010")
    assert_equal "http://127.0.0.1:4010", origin("http://127.0.0.1:4010")
    assert_equal "http://[::1]:4010", origin("http://[::1]:4010")
    assert_equal "http://localhost", origin("http://localhost:80")
    assert_equal "http://abcdefghij234567.onion", origin("http://abcdefghij234567.onion")
  end

  def test_http_rejected_everywhere_else
    [
      "http://app.example.com",
      "http://app.example.com:4010",
      "http://192.168.1.10:4010",
      "http://onion", # ".onion" is a suffix rule, not a substring one
      "http://evil.example/.onion"
    ].each do |bad|
      assert_raises(ArgumentError, bad) { origin(bad) }
    end
  end

  def test_non_origins_rejected
    ["", "not a url", "ftp://app.example.com", "https://user:pw@app.example.com"].each do |bad|
      assert_raises(ArgumentError, bad) { origin(bad) }
    end
  end
end

class ReadLimitedTest < Minitest::Test
  # The ceiling is enforced on the bytes actually READ: Content-Length is
  # attacker-authored and a chunked body has none, so neither bounds what the
  # process buffers.
  def read(io, limit = 1024)
    UltidemPresentationVerifier.read_limited(io, limit)
  end

  def test_body_under_the_limit
    assert_equal '{"nonce":"abc"}', read(StringIO.new('{"nonce":"abc"}'))
  end

  def test_empty_body
    assert_equal "", read(StringIO.new(""))
  end

  def test_body_of_exactly_the_limit
    assert_equal "x" * 1024, read(StringIO.new("x" * 1024))
    assert_equal "x" * 1024, read(ChunkedIO.new("x" * 1024, 7))
  end

  def test_one_byte_over_the_limit
    assert_nil read(StringIO.new("x" * 1025))
    assert_nil read(ChunkedIO.new("x" * 1025, 7))
  end

  def test_never_buffers_past_the_limit
    # A 10 MB body against a 1 KB ceiling: what matters is that the reader
    # stops, rather than materialising 10 MB and measuring it afterwards.
    io = ChunkedIO.new("x" * (10 * 1024 * 1024), 4096)
    assert_nil read(io)
    assert_operator io.consumed, :<=, 1024 + 4096
  end

  def test_default_limit_is_the_wire_contract_ceiling
    assert_equal 80 * 1024, UltidemPresentationVerifier::PRESENTATION_BODY_LIMIT
    over = "x" * (UltidemPresentationVerifier::PRESENTATION_BODY_LIMIT + 1)
    assert_nil UltidemPresentationVerifier.read_limited(StringIO.new(over))
  end

  def test_result_is_utf8
    assert_equal Encoding::UTF_8, read(StringIO.new('{"email":"adá@example.com"}')).encoding
  end
end

# Net::HTTP.start stand-in: records each request, answers from a queue.
class FakeHTTP
  Response = Struct.new(:code, :body, :ok) do
    def is_a?(klass)
      klass == Net::HTTPSuccess ? ok : super
    end
  end

  attr_reader :requests

  def initialize(*answers)
    @answers = answers
    @requests = []
  end

  def start(*_args, **_kwargs)
    yield self
  end

  def request(req)
    @requests << req
    answer = @answers.shift
    raise answer if answer.is_a?(Exception)

    status, body = answer
    Response.new(status.to_s, JSON.generate(body), status == 200)
  end
end

def binding_jws(iss:, sub:, exp:)
  enc = ->(h) { Base64.urlsafe_encode64(JSON.generate(h), padding: false) }
  "#{enc.call(alg: 'ML-DSA-87', typ: 'ultidem-client-binding+jwt')}.#{enc.call(iss: iss, sub: sub, origins: ['http://localhost:4010'], iat: 0, exp: exp)}.c2ln"
end

class ClientBindingCacheTest < Minitest::Test
  ISSUER = "https://oauth.example"

  def cache
    UltidemPresentationVerifier::ClientBindingCache.new(issuer: "#{ISSUER}/", client_id: "cli_1", client_secret: "s3cret")
  end

  def test_fetches_with_basic_auth_and_caches
    jws = binding_jws(iss: ISSUER, sub: "cli_1", exp: Time.now.to_i + 86_400)
    http = FakeHTTP.new([200, { binding: jws }])
    c = cache
    Net::HTTP.stub(:start, http.method(:start)) do
      assert_equal({ "issuer" => ISSUER, "id" => "cli_1", "binding" => jws }, c.client)
      c.client # cached: no second fetch
    end
    assert_equal 1, http.requests.length
    assert_equal "/api/oauth/client-binding", http.requests[0].path
    assert_equal "Basic #{Base64.strict_encode64('cli_1:s3cret')}", http.requests[0]["authorization"]
  end

  def test_issuer_mismatch_names_the_setting
    http = FakeHTTP.new([200, { binding: binding_jws(iss: "https://other.example", sub: "cli_1", exp: Time.now.to_i + 86_400) }])
    Net::HTTP.stub(:start, http.method(:start)) do
      err = assert_raises(UltidemPresentationVerifier::SignInUnavailable) { cache.client }
      assert_equal "client_binding_unavailable", err.code
      assert_includes err.message, "ULTIDEM_ISSUER_URI"
    end
  end

  def test_refused_fetch_is_unavailable
    http = FakeHTTP.new([401, { error: "invalid_client" }])
    Net::HTTP.stub(:start, http.method(:start)) do
      err = assert_raises(UltidemPresentationVerifier::SignInUnavailable) { cache.client }
      assert_equal "client_binding_unavailable", err.code
    end
  end

  def test_failed_refresh_serves_a_still_valid_binding
    # Inside the refresh hour but not yet expired: refresh, fail, keep it.
    jws = binding_jws(iss: ISSUER, sub: "cli_1", exp: Time.now.to_i + 1800)
    http = FakeHTTP.new([200, { binding: jws }], [500, {}])
    c = cache
    Net::HTTP.stub(:start, http.method(:start)) do
      c.client
      assert_equal jws, c.client["binding"]
    end
    assert_equal 2, http.requests.length
  end
end

class SidecarCallsTest < Minitest::Test
  def test_request_entries_returns_the_wire_entries
    entry = { "facts" => ["bafkreiemail"], "disclose" => ["v1"], "maxAgeDays" => 365 }
    http = FakeHTTP.new([200, { ok: true, credentials: [entry] }])
    Net::HTTP.stub(:start, http.method(:start)) do
      assert_equal [entry], UltidemPresentationVerifier.request_entries(UltidemPresentationVerifier::SIGN_IN_FACTS)
    end
    assert_equal "/entries", http.requests[0].path
    assert_equal({ "entries" => [{ "fact" => "email", "disclose" => ["email"], "maxAgeDays" => 365 }] },
                 JSON.parse(http.requests[0].body))
  end

  def test_unknown_fact_is_unavailable
    http = FakeHTTP.new([200, { ok: false, reason: "UNKNOWN_FACT", fact: "shoe_size" }])
    Net::HTTP.stub(:start, http.method(:start)) do
      err = assert_raises(UltidemPresentationVerifier::SignInUnavailable) do
        UltidemPresentationVerifier.request_entries([{ "fact" => "shoe_size" }])
      end
      assert_equal "fact_definitions_unavailable", err.code
      assert_includes err.message, "UNKNOWN_FACT shoe_size"
    end
  end

  def test_verify_reads_email_and_omitted
    http = FakeHTTP.new([200, { ok: true, sub: "nym_x", assurance: 1, email: "a@b.c",
                                credentials: [{ name: "email", disclosed: { email: "a@b.c" } }], omitted: [["bafkreiage"]] }])
    Net::HTTP.stub(:start, http.method(:start)) do
      result = UltidemPresentationVerifier.verify(request: {}, presentation: {})
      assert_equal true, result[:ok]
      assert_equal "a@b.c", result[:email]
      assert_equal [["bafkreiage"]], result[:omitted]
    end
  end

  def test_verify_passes_reason_through_and_fails_closed
    http = FakeHTTP.new([200, { ok: false, reason: "INVALID_REQUEST" }], Errno::ECONNREFUSED.new)
    Net::HTTP.stub(:start, http.method(:start)) do
      assert_equal({ ok: false, reason: "INVALID_REQUEST" }, UltidemPresentationVerifier.verify(request: {}, presentation: {}))
      assert_equal({ ok: false, reason: "VERIFIER_UNAVAILABLE" }, UltidemPresentationVerifier.verify(request: {}, presentation: {}))
    end
  end
end

class VerifyTokenTest < Minitest::Test
  def test_verified_token_returns_its_claims
    http = FakeHTTP.new([200, { ok: true, claims: { sub: "nym_x", nonce: "n" } }])
    Net::HTTP.stub(:start, http.method(:start)) do
      result = UltidemPresentationVerifier.verify_token("h.p.s", audience: "cli")
      assert_equal true, result[:ok]
      assert_equal "nym_x", result[:claims]["sub"]
    end
    assert_equal "/token", http.requests[0].path
    assert_equal({ "token" => "h.p.s", "audience" => "cli", "typ" => "JWT" }, JSON.parse(http.requests[0].body))
  end

  def test_refusal_passes_through_and_no_sidecar_fails_closed
    http = FakeHTTP.new([200, { ok: false, reason: "TOKEN_ALG_UNSUPPORTED" }], Errno::ECONNREFUSED.new)
    Net::HTTP.stub(:start, http.method(:start)) do
      assert_equal({ ok: false, reason: "TOKEN_ALG_UNSUPPORTED" }, UltidemPresentationVerifier.verify_token("h.p.s", audience: "cli"))
      assert_equal({ ok: false, reason: "VERIFIER_UNAVAILABLE" }, UltidemPresentationVerifier.verify_token("h.p.s", audience: "cli"))
    end
    assert_equal({ ok: false, reason: "TOKEN_MALFORMED" }, UltidemPresentationVerifier.verify_token(nil, audience: "cli"))
  end
end

class RequestStoreTest < Minitest::Test
  CLIENT = { "issuer" => "https://oauth.example", "id" => "cli_1", "binding" => "a.b.c" }.freeze
  ENTRY = { "facts" => ["bafkreiemail"], "disclose" => ["v1"] }.freeze

  def mint(facts)
    bindings = Object.new
    bindings.define_singleton_method(:client) { CLIENT }
    UltidemPresentationVerifier.stub(:bindings, bindings) do
      UltidemPresentationVerifier.stub(:request_entries, [ENTRY]) do
        UltidemPresentationRequestStore.mint("http://localhost:4010", facts)
      end
    end
  end

  def test_mints_a_v2_request_with_the_client_binding
    request = mint(UltidemPresentationVerifier::SIGN_IN_FACTS)
    assert_equal 2, request["v"]
    assert_equal CLIENT, request["client"]
    assert_equal [ENTRY], request["credentials"]
    assert_operator request["nonce"].length, :>=, 22
    assert_equal request, UltidemPresentationRequestStore.take(request["nonce"])
    assert_nil UltidemPresentationRequestStore.take(request["nonce"]), "single-use"
  end

  def test_identity_only_asks_the_sidecar_nothing
    assert_equal [], mint([])["credentials"]
  end
end

class UserInfoTest < Minitest::Test
  def strategy_for(attributes)
    strategy = OmniAuth::Strategies::OpenIDConnect.new(nil, client_options: { identifier: "client" })
    strategy.extend(UltidemSidecarIdToken)
    claims = { "sub" => "123", "iss" => "issuer", "aud" => "client", "iat" => 1, "exp" => 2 }
    UltidemPresentationVerifier.stub(:verify_token, { ok: true, claims: claims }) do
      strategy.send(:decode_id_token, "token")
    end

    info = OpenIDConnect::ResponseObject::UserInfo.new(attributes.with_indifferent_access)
    token = Minitest::Mock.new
    token.expect(:userinfo!, info)
    strategy.instance_variable_set(:@access_token, token)
    strategy
  end

  def test_rejects_missing_empty_different_and_coerced_subjects
    [{}, { sub: "" }, { sub: "other" }, { sub: 123 }].each do |attributes|
      strategy = strategy_for(attributes)
      assert_raises(OmniAuth::Error) { strategy.uid }
    end
  end

  def test_reads_userinfo_once_and_keeps_id_claims_out_of_raw_info
    strategy = strategy_for(sub: "123", email: "user@example.com")
    assert_equal "123", strategy.uid
    raw = strategy.extra[:raw_info]
    assert_equal "user@example.com", raw["email"]
    refute raw.key?("iss")
  end
end

require_relative "../app/services/age_check"
require_relative "../config/session_lock"

class AgeCheckTest < Minitest::Test
  def setup
    @session = {}
    @age = AgeCheck.new(@session, "one")
  end

  def group(level, answer = true)
    { "verification" => { "assurance_level" => level }, "claims" => { "age_over_18" => answer } }
  end

  def token(groups, low: false, sub: "one", exp: Time.now.to_i + 900)
    @age.token({ "sub" => sub, "exp" => exp, "verified_claims" => groups }, low)
  end

  def test_complete_groups_and_proof_lifetime
    assert_equal "NOT_PROVEN", token([group("high", false), group("low")])[:reason]
    assert_nil token(group("high", 1))[:proof]
    assert_equal "SUBJECT_NOT_SIGNED_IN_USER", token(group("high"), sub: "two")[:reason]
    proof = token([group("high"), group("low")], low: true)[:proof]
    assert_equal "high", proof[:level]
    assert_operator proof[:exp], :<=, Time.now.to_i + 600
    assert_equal proof, token(group("low"), low: true)[:proof]
    assert_equal proof, token(nil)[:proof]
    @session[:age][:exp] = Time.now.to_i
    assert_nil @age.result[:proof]
  end

  def test_direct_requires_the_saved_fact_and_numeric_predicate
    request = { "credentials" => [{ "facts" => ["a"] }] }
    proof = { "name" => "age", "fact" => "b", "assuranceLevel" => "low",
              "exp" => Time.now.to_i + 30, "disclosed" => { "over_18" => 1 } }
    verdict = { ok: true, sub: "one", credentials: [proof] }
    assert_nil @age.presentation(request, true, verdict)[:proof]
    proof["fact"] = "a"
    assert_nil @age.presentation(request, false, verdict)[:proof]
    proof["disclosed"]["over_18"] = true
    assert_nil @age.presentation(request, true, verdict)[:proof]
    proof["disclosed"]["over_18"] = 1
    assert_equal proof["exp"], @age.presentation(request, true, verdict)[:proof][:exp]
  end

  def test_overlapping_requests_load_and_commit_under_one_lock
    saved = { nonce: "once" }
    app = SessionLock.new(lambda do |_env|
      session = saved.dup
      sleep 0.01
      nonce = session.delete(:nonce)
      saved = session
      nonce
    end)
    threads = 2.times.map { Thread.new { app.call("HTTP_COOKIE" => "_ultidem_example=visitor") } }
    assert_equal ["once"], threads.map(&:value).compact
  end
end
