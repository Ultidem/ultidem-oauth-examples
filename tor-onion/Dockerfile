FROM node:24-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js age-routes.js age-direct.js age-check.js ultidem-verify.js ./
COPY public ./public
EXPOSE 4017
CMD ["node", "server.js"]
