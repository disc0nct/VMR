FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install
COPY tsconfig.json ./
COPY prisma ./prisma
COPY src ./src
RUN npm run build || echo "build skip"
EXPOSE 3001
CMD ["node", "dist/main.js"]
