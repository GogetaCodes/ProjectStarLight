FROM node:20-alpine AS builder

WORKDIR /app

# Accept build-time env vars for the React static build
ARG REACT_APP_API_URL=http://localhost:8000
ARG REACT_APP_DEFAULT_API_KEY=dev_key_insecure_change_in_production
ENV REACT_APP_API_URL=$REACT_APP_API_URL
ENV REACT_APP_DEFAULT_API_KEY=$REACT_APP_DEFAULT_API_KEY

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
