# syntax=docker/dockerfile:1.6
# ─────────────────────────────────────────────────────────────────────────────
# GuardrailLab Frontend -- two-stage build
#
# Stage 1 (build): Node 20 Alpine → Vite production build
# Stage 2 (serve): nginx 1.27 Alpine → static file server + /api proxy
#
# Build args (all have safe defaults):
#   VITE_FLAGSMITH_SERVER_KEY  Flagsmith SDK key   (default: offline mode)
#   VITE_TARGET_APP_URL        Backend URL seen by browser
#                              (default: empty → nginx proxy handles /api/)
#   VITE_OPENROUTER_API_KEY    OpenRouter key      (default: empty)
# ─────────────────────────────────────────────────────────────────────────────

FROM node:20-alpine AS build

WORKDIR /app

# Install deps first for layer caching
COPY package.json package-lock.json* ./
RUN npm ci --prefer-offline

# Build arguments -- baked into the static bundle at build time
ARG VITE_FLAGSMITH_SERVER_KEY=offline
ARG VITE_TARGET_APP_URL=
ARG VITE_OPENROUTER_API_KEY=

ENV VITE_FLAGSMITH_SERVER_KEY=${VITE_FLAGSMITH_SERVER_KEY}
ENV VITE_TARGET_APP_URL=${VITE_TARGET_APP_URL}
ENV VITE_OPENROUTER_API_KEY=${VITE_OPENROUTER_API_KEY}

COPY . .
RUN npm run build

# ── Serve stage ───────────────────────────────────────────────────────────────
FROM nginx:1.27-alpine AS serve

# Remove default nginx site
RUN rm /etc/nginx/conf.d/default.conf

# Install wget for healthcheck
RUN apk add --no-cache wget

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -qO- http://localhost/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
