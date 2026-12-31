class AgeController < ApplicationController
  skip_before_action :verify_authenticity_token, only: %i[request_presentation verify]
  before_action :require_user
  before_action :read_json, only: %i[request_presentation verify]

  def result
    render json: @age.result
  end

  def start
    pending = { "low" => request.GET["allowLowAge"] == "1", "expires" => Time.now.to_i + 300 }
    url = AgeOidc.new(pending).authorization_url
    session[:age_request] = pending
    redirect_to url, allow_other_host: true
  end

  def callback
    pending = session[:age_request]
    query = request.GET
    if pending && pending["omniauth.state"] == query["state"] && pending["expires"] > Time.now.to_i
      session.delete(:age_request)
      complete(pending, query)
    else
      @age.failure("REQUEST_EXPIRED")
    end
    redirect_to "/profile"
  end

  def request_presentation
    low = @body["allowLowAge"] == true
    facts = [{ "fact" => "age", "disclose" => ["over_18"], "allowLowAge" => low }]
    minted = UltidemPresentationRequestStore.mint(UltidemPresentationVerifier.origin, facts)
    session[:age_direct] = { nonce: minted["nonce"], low: low }
    render json: { request: minted }
  rescue UltidemPresentationVerifier::SignInUnavailable => error
    return render json: { reason: "no_checks_available" } if error.message.include?("UNKNOWN_FACT")

    render json: { reason: "SERVICE_UNAVAILABLE" }, status: :service_unavailable
  end

  def verify
    pending = session[:age_direct]
    if pending && pending[:nonce] == @body["nonce"]
      session.delete(:age_direct)
      stored = UltidemPresentationRequestStore.take(pending[:nonce])
    end
    return render json: { reason: "NONCE_UNKNOWN_OR_REPLAYED" } unless stored

    verdict = UltidemPresentationVerifier.verify(request: stored, presentation: @body["presentation"])
    render json: @age.presentation(stored, pending[:low], verdict)
  end

  private

  def require_user
    response.set_header("Cache-Control", "no-store")
    sub = session[:user]&.dig("id_claims", "sub")
    return head :unauthorized unless sub.present?

    @age = AgeCheck.new(session, sub)
  end

  def read_json
    return head :bad_request unless request.media_type == "application/json"

    raw = UltidemPresentationVerifier.read_limited(request.body)
    @body = JSON.parse(raw) if raw
    head :bad_request unless @body.is_a?(Hash)
  rescue JSON::ParserError
    head :bad_request
  end

  def complete(pending, query)
    return @age.failure("DECLINED") if query["error"] == "access_denied"
    return @age.failure("REQUEST_EXPIRED") if query["error"] || !query["code"].is_a?(String)

    claims = AgeOidc.new(pending, query["code"]).exchange
    @age.token(claims, pending["low"])
  rescue StandardError
    @age.failure("REQUEST_EXPIRED")
  end
end
