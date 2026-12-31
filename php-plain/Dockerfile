FROM composer:2 AS deps
WORKDIR /app
COPY composer.json ./
RUN composer install --no-dev --optimize-autoloader

FROM php:8.4-cli
WORKDIR /app
COPY --from=deps /app/vendor ./vendor
# Every routed script plus the browser-side helper.
COPY age.php age-check.php age.js lib.php index.php login.php router.php \
     signin-errors.php signin-request.php signin-verify.php \
     extension-signin.js one-signin.css one-signin-inline.js ./
EXPOSE 4011
CMD ["php", "-S", "0.0.0.0:4011", "router.php"]
