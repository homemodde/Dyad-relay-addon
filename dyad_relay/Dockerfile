ARG BUILD_FROM
FROM ${BUILD_FROM}

RUN apk add --no-cache nodejs npm jq

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY run.sh /run.sh
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
