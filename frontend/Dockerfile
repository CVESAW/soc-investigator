FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
EXPOSE 5173
# The Vite dev server proxies /api to the backend (see vite.config.ts), so the
# browser only ever makes same-origin requests.
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
