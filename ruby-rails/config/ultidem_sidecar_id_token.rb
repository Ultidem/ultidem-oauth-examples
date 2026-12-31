module UltidemSidecarIdToken
  # Let Rails handle age callbacks before OmniAuth builds a sign-in profile.
  def callback_call
    return call_app! if request.GET["state"].to_s.start_with?("age.")

    super
  end

  private

  def decode_id_token(id_token)
    result = UltidemPresentationVerifier.verify_token(id_token, audience: options.client_options.identifier)
    raise ::OpenIDConnect::ResponseObject::IdToken::InvalidToken, "id_token refused: #{result[:reason]}" unless result[:ok]

    claims = ActiveSupport::HashWithIndifferentAccess.new(result[:claims])
    @id_token_sub = claims[:sub]
    ::OpenIDConnect::ResponseObject::IdToken.new(claims)
  end

  # The gem normally merges ID claims over UserInfo here. access_token
  # completes the gem's verify_id_token! before we read the original response.
  def user_info
    return @user_info if @user_info

    info = access_token.userinfo!
    sub = info.raw_attributes["sub"] # info.sub coerces non-strings
    raise OmniAuth::Error, "Invalid UserInfo" unless sub.is_a?(String) && !sub.empty? && sub == @id_token_sub

    @user_info = info
  end
end
