FROM node:22-bookworm-slim AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 wirequarry \
    && useradd --uid 10001 --gid 10001 --no-create-home wirequarry \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/wirequarry
COPY backend/wirequarry ./backend/wirequarry
COPY --from=frontend /build/dist ./frontend/dist
# Keep application code readable by the runtime user even after a private checkout.
RUN chmod -R a+rX /app/backend /app/frontend/dist
ENV PYTHONPATH=/app/backend WIREQUARRY_DATA_DIR=/var/lib/wirequarry
USER 10001:10001
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "wirequarry.main:app", "--host", "0.0.0.0", "--port", "8765", "--no-proxy-headers"]
