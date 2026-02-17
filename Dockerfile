FROM node:20-alpine

WORKDIR /opt/codethreat

COPY dist/index.js ./index.js
COPY package.json ./package.json

ENTRYPOINT ["node", "/opt/codethreat/index.js"]
