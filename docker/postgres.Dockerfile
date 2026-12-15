FROM postgres:17-bookworm
COPY --chmod=0755 docker/postgres-init.sh /docker-entrypoint-initdb.d/01-wirequarry.sh
