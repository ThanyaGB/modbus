#!/bin/sh
# add the static route that sends traffic for the other segment through the firewall container
[ -n "$ROUTE" ] && ip route replace $ROUTE
exec "$@"
