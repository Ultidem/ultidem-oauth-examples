FROM node:24-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js age-routes.js age-direct.js age-check.js account-checks.js ultidem-verify.js smoke.mjs ./
COPY public ./public
EXPOSE 4001
CMD ["node", "server.js"]
