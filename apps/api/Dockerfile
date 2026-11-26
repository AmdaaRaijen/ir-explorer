FROM node:22-slim
RUN corepack enable
WORKDIR /app
COPY . .
RUN pnpm install --frozen-lockfile --filter @ir/api...
ENV IR_DATA_DIR=/app/data API_PORT=4000
EXPOSE 4000
CMD ["pnpm", "--filter", "@ir/api", "start"]
