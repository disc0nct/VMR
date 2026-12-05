FROM node:22.23.5-alpine
# OP-011: the floor is the DIRECT DEPENDENCY floor, not a habit. backend depends
# on undici@8.10.2, whose own engines.node is ">=22.19.0", and src/lib/msu-egress.ts
# imports it at MODULE LOAD (it is reached through the lifecycle routes), so a
# node:20 image could not even load the backend. The image is pinned newer on the
# same Node 22 line for the supply-chain image gate; the root engines field stays
# at the dependency floor, and scripts/documentation-contract.test.mjs derives
# that floor from the lockfile and refuses any image or engine below it.
#
# OP-010: the BUILD CONTEXT is the repository root (docker-compose.yml:
# `build: { context: ., dockerfile: backend/Dockerfile }`), because the single
# tracked lockfile is the ROOT package-lock.json and a context narrowed to ./backend
# cannot see it. The old `COPY package.json ./` + `RUN npm install` had no lockfile
# at all: npm install with no lockfile EXITS 0 and floats to whatever the registry
# serves that day, so CI's root `npm ci` governed nothing about this image's
# contents. `npm ci` is the lockfile-bound form (no lockfile => nonzero exit).
# osslsigncode is NOT packaged for Alpine (verified 2026-09-13: no alpine
# repo on Repology, no APKBUILD in aports community/testing) — build the
# pinned 2.14 release from source. Same version validated on dev (Windows
# osslsigncode 2.14 verifies MSU CAB containers, timestamp-anchored).
RUN apk add --no-cache ca-certificates \
 && apk add --no-cache --virtual .osslsigncode-build cmake g++ make openssl-dev curl-dev \
 && wget -O /tmp/osslsigncode.tar.gz https://github.com/mtrojnar/osslsigncode/archive/refs/tags/2.14.tar.gz \
 && tar -xzf /tmp/osslsigncode.tar.gz -C /tmp \
 && cmake -S /tmp/osslsigncode-2.14 -B /tmp/osslsigncode-build -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /tmp/osslsigncode-build -j"$(nproc)" \
 && cmake --install /tmp/osslsigncode-build \
 && rm -rf /tmp/osslsigncode.tar.gz /tmp/osslsigncode-2.14 /tmp/osslsigncode-build \
 && apk del .osslsigncode-build \
 && apk add --no-cache libcurl libcrypto3 libssl3
WORKDIR /app
# The dependency stage is the root workspace, so npm resolves THIS repo's one
# lock graph. The workspace manifests are copied (not the sources) so the layer
# is invalidated by a manifest change and nothing else.
COPY package.json package-lock.json /vmr-workspace/
COPY backend/package.json /vmr-workspace/backend/package.json
COPY frontend/package.json /vmr-workspace/frontend/package.json
COPY shared/package.json /vmr-workspace/shared/package.json
WORKDIR /vmr-workspace
RUN npm ci --no-audit --no-fund
# The image's application directory stays /app (docker-compose.yml bind-mounts
# ./backend over it and the entrypoint/CMD are written against it), so the hoisted
# tree is copied in rather than the app being moved. backend/node_modules is
# merged over the hoisted one: npm puts the few packages that conflict with
# another workspace's range there, and node resolution from /app/dist needs them.
# It is merged with `cp -a ... /.` rather than a second COPY because a missing
# nested tree must not fail the build, and a second COPY onto the same directory
# replaces rather than merges.
RUN mkdir -p /app/node_modules \
 && cp -a /vmr-workspace/node_modules/. /app/node_modules/ \
 && if [ -d /vmr-workspace/backend/node_modules ]; then cp -a /vmr-workspace/backend/node_modules/. /app/node_modules/; fi \
 && rm -rf /vmr-workspace
WORKDIR /app
# EVERY source below is resolved against the BUILD CONTEXT, not against WORKDIR.
# The context is the repository root (see above), so `COPY prisma` would look for
# `<repo>/prisma` - which does not exist - and the build would die with
# "file not found in build context". This block still used the ./backend-relative
# spellings after the context moved, so the backend image was UNBUILDABLE while
# every OP-010 check stayed green: the contract asserted the context contained the
# lockfile, never that the paths the recipe actually COPYs exist inside it. The
# frontend half was fixed when its context moved (`COPY frontend/ ./`); this half
# was not, and nothing noticed because nothing executed a build.
#
# `package.json` is `backend/package.json`, NOT the root one, and that is load
# bearing rather than cosmetic: tsconfig `module: NodeNext` with backend's
# `"type": "module"` emits ESM, and Node decides how to read `/app/dist/main.js`
# from the NEAREST package.json. The root manifest declares no `type`, so copying
# it to /app/package.json would make `node dist/main.js` load ESM as CommonJS.
# Locked by the build-context assertions in scripts/documentation-contract.test.mjs.
COPY backend/package.json ./package.json
COPY backend/prisma ./prisma
# Generate Prisma client for the postgresql datasource (schema.prisma uses postgresql)
RUN npx prisma generate --schema=prisma/schema.prisma
COPY backend/tsconfig.json ./tsconfig.json
COPY backend/tsconfig.scripts.json ./tsconfig.scripts.json
COPY backend/src ./src
COPY backend/certs ./certs
RUN npx tsc -p tsconfig.json
# The PostgreSQL migration runner. tsconfig.json is rootDir "src", so this needs
# its own project or the runner is absent from the image entirely - and without
# it the database has no CommandNonce / CommandResultReceipt / DeviceResultKey
# tables (every dispatch 500s, every device result 401s). This is
# `backend/scripts`, NOT the repository-root `scripts/` (which exists and holds
# the operator PowerShell tooling) - a root-relative `COPY scripts` would have
# resolved, put the wrong tree in /app/scripts, and failed the build on the next
# line instead of here.
COPY backend/scripts ./scripts
RUN npx tsc -p tsconfig.scripts.json
# ENTRYPOINT (not a CMD chain) so the migration is ordered ahead of the server
# for ANY command override, and so a migration failure stops the container
# instead of starting a half-migrated database. See docker-entrypoint.sh.
COPY backend/docker-entrypoint.sh /usr/local/bin/vmr-entrypoint.sh
RUN chmod +x /usr/local/bin/vmr-entrypoint.sh
EXPOSE 3001
ENTRYPOINT ["/usr/local/bin/vmr-entrypoint.sh"]
CMD ["node", "dist/main.js"]
