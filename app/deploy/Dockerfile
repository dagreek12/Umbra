# Headless Umbra node.
#   docker build -f deploy/Dockerfile -t umbra-node .
#   docker run -d --name umbra -p 7447:7447 \
#     -v $PWD/data:/data -v $PWD/genesis.json:/genesis.json:ro \
#     -e UMBRA_PASSPHRASE='...' umbra-node --seeds seed1.example.org:7447
FROM node:22-slim
WORKDIR /opt/umbra
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY src ./src
COPY scripts ./scripts
EXPOSE 7447
VOLUME ["/data"]
ENTRYPOINT ["node", "scripts/node.js", "--data", "/data", "--genesis", "/genesis.json", "--port", "7447"]
