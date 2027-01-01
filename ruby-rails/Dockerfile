FROM ruby:3.4-slim
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Gemfile ./
RUN bundle config set --local without test && bundle install
COPY . .
EXPOSE 4010
CMD ["bundle", "exec", "puma", "-b", "tcp://0.0.0.0:4010"]
