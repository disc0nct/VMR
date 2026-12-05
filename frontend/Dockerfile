FROM node:22.23.5-alpine
# OP-011: pinned newer on the same Node 22 line for the supply-chain image gate.
# The root engines field remains the direct-dependency floor (see
# backend/Dockerfile and the documentation contract that re-derives it from
# package-lock.json).
WORKDIR /app
# OP-010: the BUILD CONTEXT is the repository root (docker-compose.yml:
# `build: { context: ., dockerfile: frontend/Dockerfile }`) because the one
# tracked lockfile is the root package-lock.json. The old `COPY package.json ./`
# + `RUN npm install` had no lockfile: it exits 0 and floats to whatever the
# registry serves that day, so CI's root `npm ci` governed nothing about this
# image. `npm ci` is the lockfile-bound form (no lockfile => nonzero exit).
# NEXT_PUBLIC_* values are baked in at build time, so pass the public API URL as
# a build arg (fallback matches the compose/network default).
ARG NEXT_PUBLIC_API_URL=http://localhost:3001/api/v1
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
COPY package.json package-lock.json /vmr-workspace/
COPY backend/package.json /vmr-workspace/backend/package.json
COPY frontend/package.json /vmr-workspace/frontend/package.json
COPY shared/package.json /vmr-workspace/shared/package.json
WORKDIR /vmr-workspace
RUN npm ci --no-audit --no-fund
RUN mkdir -p /app/node_modules \
 && cp -a /vmr-workspace/node_modules/. /app/node_modules/ \
 && if [ -d /vmr-workspace/frontend/node_modules ]; then cp -a /vmr-workspace/frontend/node_modules/. /app/node_modules/; fi \
 && rm -rf /vmr-workspace
WORKDIR /app
# Was `COPY . .` against a ./frontend context. With the root context that would
# have copied the WHOLE repository into the console image, so the copy is now the
# frontend directory's own contents - the same file set, stated exactly.
COPY frontend/ ./
# Fail the build if `next build` fails — a broken build must never ship silently.
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
