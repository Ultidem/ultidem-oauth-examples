# GET /login posts the sign-in on its own only for this app's own pages
# (app/services/one_sign_in_start.rb). No Rails boot needed. Run:
# `bundle exec ruby test/one_sign_in_start_test.rb`.

require "minitest/autorun"
require_relative "../app/services/one_sign_in_start"

class OneSignInStartTest < Minitest::Test
  def test_this_apps_own_pages_start_the_sign_in
    # The button in this tab, or in its Inline frame.
    assert OneSignInStart.auto_submit?("same-origin")
  end

  def test_anything_else_shows_a_button_to_press
    refute OneSignInStart.auto_submit?("cross-site") # a link on another site
    refute OneSignInStart.auto_submit?("same-site")  # a sibling subdomain
    refute OneSignInStart.auto_submit?("none")       # a typed address or bookmark
    refute OneSignInStart.auto_submit?(nil)          # a browser that does not say
  end
end
