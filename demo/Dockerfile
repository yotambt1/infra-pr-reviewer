FROM node
COPY . /app
RUN npm ci --prefix /app
CMD ["node", "/app/server.js"]
