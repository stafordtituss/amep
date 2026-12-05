# The Kilo Code CLI, pinned, on the same base image as the capture, with git (Kilo resolves the project from it).
# Built once, with network; the run itself is offline.
FROM node:22-bookworm-slim@sha256:de170b39439eb0e5a3444ad7d60b015614a381e10fecae2e30ec9e735122f38d
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN npm install -g @kilocode/cli@7.8.43 && kilo --version
