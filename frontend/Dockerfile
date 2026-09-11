FROM node:20-alpine
WORKDIR /app
# NEXT_PUBLIC_* values are baked in at build time, so pass the public API URL as
# a build arg (fallback matches the compose/network default).
ARG NEXT_PUBLIC_API_URL=http://localhost:3001/api/v1
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
COPY package.json ./
RUN npm install
COPY . .
# Fail the build if `next build` fails — a broken build must never ship silently.
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
