# ClauseGuard — static app served by a hardened, non-root nginx on Cloud Run.
FROM nginxinc/nginx-unprivileged:stable-alpine

# Cloud Run sends traffic to port 8080 by default; the unprivileged image runs as the "nginx" user.
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html /usr/share/nginx/html/index.html
COPY css /usr/share/nginx/html/css
COPY js /usr/share/nginx/html/js
COPY samples /usr/share/nginx/html/samples
COPY tests /usr/share/nginx/html/tests

EXPOSE 8080
