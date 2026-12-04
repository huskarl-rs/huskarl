FROM node:24-alpine@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c

WORKDIR /app
RUN corepack enable

# Install deps first for layer caching. The committed pnpm-lock.yaml pins exact
# versions; --frozen-lockfile fails the build if it drifts from package.json, so
# this PR-gating oracle can't silently change under a new upstream release.
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --prod --frozen-lockfile

COPY server.js ./

EXPOSE 3000
CMD ["node", "server.js"]
