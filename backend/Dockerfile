FROM node:20-alpine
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
COPY package.json ./
COPY prisma ./prisma
RUN npm install
# Generate Prisma client for the postgresql datasource (schema.prisma uses postgresql)
RUN npx prisma generate --schema=prisma/schema.prisma
COPY tsconfig.json ./
COPY src ./src
COPY certs ./certs
RUN npx tsc -p tsconfig.json
EXPOSE 3001
CMD ["node", "dist/main.js"]
