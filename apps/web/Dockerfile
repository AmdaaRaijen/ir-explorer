FROM node:22-slim
RUN corepack enable
WORKDIR /app
COPY . .
RUN pnpm install --frozen-lockfile --filter @ir/web...
# rewrites are baked in at build time
ARG API_URL=http://api:4000
ENV API_URL=$API_URL
RUN pnpm --filter @ir/web build
EXPOSE 3000
CMD ["pnpm", "--filter", "@ir/web", "start"]
