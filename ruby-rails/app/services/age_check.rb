class AgeCheck
  LEVELS = %w[low substantial high].freeze

  def initialize(session, sub)
    @session = session
    @sub = sub
  end

  def result
    proof = @session[:age]
    @session.delete(:age) if proof && proof[:exp] <= Time.now.to_i
    answer = { proof: @session[:age] }
    answer[:reason] = @session[:age_reason] if @session[:age_reason]
    answer
  end

  def failure(reason)
    @session[:age_reason] = reason
    result
  end

  def token(claims, low)
    return failure("SUBJECT_NOT_SIGNED_IN_USER") unless claims["sub"] == @sub

    groups = claims["verified_claims"]
    groups = [groups] unless groups.is_a?(Array)
    levels = groups.filter_map do |group|
      next unless group.is_a?(Hash) && group["claims"].is_a?(Hash) && group["verification"].is_a?(Hash)
      next unless group["claims"]["age_over_18"] == true

      group["verification"]["assurance_level"]
    end
    save((allowed(low) & levels).last, claims["exp"], low)
  end

  def presentation(request, low, verdict)
    return failure(verdict[:reason]) unless verdict[:ok]
    return failure("SUBJECT_NOT_SIGNED_IN_USER") unless verdict[:sub] == @sub

    names = low ? %w[age age_low age_estimate] : %w[age]
    proof = verdict[:credentials].find do |credential|
      names.include?(credential["name"]) &&
        request.dig("credentials", 0, "facts").include?(credential["fact"]) &&
        credential.dig("disclosed", "over_18") == 1 &&
        allowed(low).include?(credential["assuranceLevel"])
    end
    return failure(low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN") unless proof

    save(proof["assuranceLevel"], proof["exp"], low, proof["name"])
  end

  private

  def allowed(low)
    low ? LEVELS : LEVELS.drop(1)
  end

  def save(level, exp, low, fact = nil)
    now = Time.now.to_i
    return failure(low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN") unless level && exp.is_a?(Integer) && exp > now

    prior = result[:proof]
    @session.delete(:age_reason)
    if !prior || LEVELS.index(level) >= LEVELS.index(prior[:level])
      @session[:age] = { level: level, exp: [exp, now + 600].min, evidence: evidence(level, fact) }
    end
    result
  end

  def evidence(level, fact)
    return ", from a passport or wallet licence" unless level == "low"
    return ", from an age estimate" if fact == "age_estimate"
    return ", from a less certain document check" if fact

    ", from an estimate or a less certain document check (such as a physical licence)"
  end
end
