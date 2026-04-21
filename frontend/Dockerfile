FROM node:20-alpine AS builder

WORKDIR /app

# BF2 / PF-4: only non-sensitive build-time vars. The API key is NEVER
# baked into the static bundle — it is provided at runtime via the
# Settings UI and persisted in localStorage only.
ARG REACT_APP_API_URL=http://localhost:8000
ENV REACT_APP_API_URL=$REACT_APP_API_URL

COPY package*.json ./
RUN npm install --legacy-peer-deps

COPY . .
RUN npm run build

FROM node:20-alpine

WORKDIR /app

RUN npm install -g serve

COPY --from=builder /app/build ./build

EXPOSE 3000

CMD ["serve", "-s", "build", "-l", "3000"]
