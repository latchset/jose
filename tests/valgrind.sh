#!/bin/sh
# Run one meson test under valgrind. Valgrind is the default on Linux.
# Set JOSE_NO_VALGRIND to run the test directly. macOS has no valgrind,
# so the test is run directly there as well.
#
# vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80:

set -e

if [ -n "${JOSE_NO_VALGRIND}" ] && [ "${JOSE_NO_VALGRIND}" != "0" ]; then
    exec "$@"
fi

case "$(uname -s)" in
Darwin)
    exec "$@"
    ;;
esac

if ! command -v valgrind >/dev/null 2>&1; then
    echo "valgrind is not installed; set JOSE_NO_VALGRIND=1 to run without it" >&2
    exit 1
fi

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
supp="${here}/valgrind.supp"

# A shell script is not a program valgrind can start. Run it with the
# shell, and follow the programs it starts so the jose commands are
# checked too.
run=""
magic=$(od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n')
if [ "${magic}" != "7f454c46" ]; then
    run="/bin/sh"
fi

# Follow jose commands started by a script, but not the ordinary system
# utilities those scripts call. Those utilities leak on their own.
skip='cat,*/cat,chmod,*/chmod,cksum,*/cksum,cmp,*/cmp,coreutils,*/coreutils,cut,*/cut,fold,*/fold,grep,*/grep,head,*/head,jq,*/jq,ls,*/ls,mktemp,*/mktemp,rm,*/rm,sed,*/sed,tail,*/tail,wc,*/wc'

exec valgrind \
    --quiet \
    --error-exitcode=99 \
    --leak-check=full \
    --show-leak-kinds=definite,indirect \
    --errors-for-leak-kinds=definite,indirect \
    --trace-children=yes \
    --trace-children-skip="${skip}" \
    --suppressions="${supp}" \
    --gen-suppressions=no \
    ${run} "$@"
