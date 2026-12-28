#!/bin/bash
# Launcher for Hatch (hides harmless GTK theme warnings)
exec /usr/bin/python3 "$(dirname "$(readlink -f "$0")")/hatch.py" "$@" 2> >(grep -v -e 'Theme parsing error' -e '^$' >&2)
