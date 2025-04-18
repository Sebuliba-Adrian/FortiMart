#!/usr/bin/env bash
set -e

if [ ! -f /var/www/html/wp-config.php ]; then
  exec docker-entrypoint.sh apache2-foreground
fi

if [ -f /var/www/html/wp-config.php ] && [ ! -f /var/www/html/.init-done ]; then
  touch /var/www/html/.init-done
fi

exec docker-entrypoint.sh apache2-foreground