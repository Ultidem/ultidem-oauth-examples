# Run just the strategy's authorization and verified token exchange. Its
# normal callback would also fetch UserInfo and construct a sign-in.
class AgeOidc < OmniAuth::Strategies::OpenIDConnect
  def initialize(pending, code = nil)
    super(nil, **Rails.application.config.x.ultidem_oidc, scope: [:openid], prompt: :consent)
    @pending = pending
    @code = code
  end

  def authorization_url
    verification = { trust_framework: nil }
    verification[:assurance_level] = { values: AgeCheck::LEVELS } if session["low"]
    group = { verification: verification, claims: { age_over_18: nil } }
    options.extra_authorize_params = { claims: JSON.generate(id_token: { verified_claims: group }) }
    discover!
    authorize_uri
  end

  def exchange
    discover!
    client.authorization_code = @code
    access_token # includes verify_id_token! and the sidecar decode hook
    @claims
  end

  private

  def session = @pending
  def params = {} # never take a verifier, nonce or redirect URI from the page

  def new_state
    session["omniauth.state"] = "age.#{super}"
  end

  def decode_id_token(token)
    super.tap { |decoded| @claims = decoded.raw_attributes }
  end
end
