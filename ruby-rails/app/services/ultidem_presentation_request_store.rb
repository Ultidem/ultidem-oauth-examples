require "securerandom"

# Pending presentation requests (v2), keyed by their single-use
# nonce.
#
# One entry per sign-in attempt, taken (deleted) exactly once at verification
# — that single removal is what makes a replay find nothing. The stored copy
# is what the verifier hashes: every proof is bound to
# the One digest (SHA-512 ‖ SHA3-512) of the canonical JSON of the request,
# recomputed from THIS copy, never
# from anything the page sends.
#
# In-process only — fine for a single-instance demo. A multi-worker or
# multi-node deployment would back this with Redis (or similar); the
# single-use + TTL contract is the only thing that must hold. A class-level
# Mutex guards the shared hash.
class UltidemPresentationRequestStore
  TTL_SECONDS = 300

  @mutex = Mutex.new
  @entries = {} # nonce => { request:, expires_at: }

  class << self
    # A ≥128-bit, printable-ASCII, single-use nonce (43 chars base64url).
    def mint_nonce
      SecureRandom.urlsafe_base64(32, false)
    end

    # Build and remember a request for `origin` asking for `facts`
    # (UltidemPresentationVerifier::SIGN_IN_FACTS shape; [] for identity
    # only): this app's client binding, a fresh nonce, and the request entries
    # the sidecar's /entries builds from the fact names. `identity:core` is
    # implied and never listed. Raises
    # UltidemPresentationVerifier::SignInUnavailable when the binding or the
    # fact definitions cannot be had — answer 503, never a request the
    # extension refuses.
    def mint(origin, facts)
      client = UltidemPresentationVerifier.bindings.client
      credentials = facts.empty? ? [] : UltidemPresentationVerifier.request_entries(facts)
      request = {
        "v" => UltidemPresentationVerifier::PRESENTATION_VERSION,
        "origin" => origin,
        "client" => client,
        "nonce" => mint_nonce,
        "credentials" => credentials
      }
      @mutex.synchronize do
        sweep_locked
        # The global store holds 128 requests and evicts the oldest.
        # In production, add a rate limit per client.
        @entries.shift if @entries.size >= 128
        @entries[request["nonce"]] = { request: request, expires_at: Time.now.to_i + TTL_SECONDS }
      end
      request
    end

    # Return the stored request for `nonce` and forget it; nil if unknown,
    # already used, or expired. Deleting on read is what enforces single-use.
    def take(nonce)
      return nil unless nonce.is_a?(String) && !nonce.empty?

      entry = @mutex.synchronize { @entries.delete(nonce) }
      return nil if entry.nil? || entry[:expires_at] < Time.now.to_i

      entry[:request]
    end

    private

    # Drop expired entries opportunistically so the demo store can't grow
    # unbounded. Caller must hold the mutex.
    def sweep_locked
      now = Time.now.to_i
      @entries.delete_if { |_, entry| entry[:expires_at] < now }
    end
  end
end
