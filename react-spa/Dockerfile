FROM node:24-alpine AS build
WORKDIR /app
COPY package.json ./
RUN npm install
COPY index.html vite.config.js ./
COPY src ./src
COPY public ./public
RUN npm run build

FROM node:24-alpine
WORKDIR /app
# server.js imports @ultidem/sdk at runtime, so the final stage
# needs deps too.
COPY package.json ./
RUN npm install --omit=dev
COPY --from=build /app/dist ./dist
COPY server.js age-session.js age-direct.js age-check.js ultidem-verify.js ./
EXPOSE 4013
CMD ["node", "server.js"]
