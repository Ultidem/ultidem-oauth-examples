FROM golang:1.27-alpine AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY main.go verify.go age.go age.js extension-signin.js one-signin.css one-signin-inline.js ./
RUN CGO_ENABLED=0 go build -o /ultidem-example .

FROM alpine:3.25
RUN apk add --no-cache ca-certificates
COPY --from=build /ultidem-example /ultidem-example
EXPOSE 4005
CMD ["/ultidem-example"]
