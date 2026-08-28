FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY prisma ./prisma
RUN npm install
# Generate Prisma client for the postgresql datasource (schema.prisma)
RUN npx prisma generate
COPY tsconfig.json ./
COPY src ./src
RUN npm run build || echo "build skip"
EXPOSE 3001
CMD ["node", "dist/main.js"]
