FROM node:22-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg libreoffice-writer libreoffice-calc libreoffice-impress && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
CMD ["node","server.js"]
