FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY gate.mjs server.mjs sessions.mjs ./
RUN mkdir /data && chown 1000:1000 /data
USER 1000:1000
CMD ["node", "server.mjs"]
