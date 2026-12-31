FROM alpine:3.25
RUN apk add --no-cache bash curl jq openssl coreutils
WORKDIR /app
COPY walkthrough.sh ./
ENTRYPOINT ["bash", "./walkthrough.sh"]
