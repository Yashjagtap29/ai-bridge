FROM node:24-alpine
RUN apk add --no-cache su-exec
WORKDIR /app
COPY package.json app.mjs entrypoint.sh ./
RUN chmod 755 entrypoint.sh && chmod 644 package.json app.mjs
ENV PORT=8080 DB_PATH=/data/ai-bridge.db
VOLUME ["/data"]
EXPOSE 8080
# Starts as root only so entrypoint.sh can chown the /data volume,
# then drops to the `node` user before running the app.
CMD ["./entrypoint.sh"]
