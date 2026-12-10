# Retain the original Debian payload when applying a second source overlay.
ensure_diversion() {
    current=$(dpkg-divert --truename "$1")
    if [ "$current" = "$1" ]; then
        dpkg-divert --local --rename --add --divert "$2" "$1"
    else
        test "$current" = "$2"
        test "$(dpkg-divert --listpackage "$1")" = LOCAL
        test -f "$2"
    fi
}
