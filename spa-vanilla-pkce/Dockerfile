FROM node:24-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js age-session.js age-direct.js age-check.js ultidem-verify.js ./
COPY public ./public
EXPOSE 4006
CMD ["node", "server.js"]
