FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY prisma ./prisma
RUN npm install
# Generate Prisma client for the postgresql datasource (schema.prisma uses postgresql)
RUN npx prisma generate --schema=prisma/schema.prisma
COPY tsconfig.json ./
COPY src ./src
RUN npx tsc -p tsconfig.json
EXPOSE 3001
CMD ["node", "dist/main.js"]
