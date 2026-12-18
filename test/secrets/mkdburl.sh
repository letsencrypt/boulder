#!/bin/bash

set -feuxo pipefail

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

USERS=(
  sa
  sa_ro
  cert_checker
  badkeyrevoker
  incidents_sa
  incidents_sa_admin
  mtpublisher1
  mtca1
  mtcb1
  mtpublisher2
  mtca2
  mtcb2
)

DB_STYLE="proxysql"
export DB_ADDR="boulder-proxysql:6033"

if [[ "${USE_VITESS}" == "true" ]]
then
  DB_STYLE="vitess"
  export DB_ADDR="boulder-vitess:33577"
fi

find "${DIR}" -name '*_dburl' -print0 | xargs --verbose --null --no-run-if-empty rm -f

for DB_USER in "${USERS[@]}" ; do
  if [ "${BOULDER_CONFIG_DIR}" = "test/config-next" ]; then
    DB=boulder_sa_next
  else
    DB=boulder_sa
  fi

  case "${DB_USER}" in
    mtca1|mtcb1|mtpublisher1) DB=mtcmeta_44947_4_1_0_3 ;;
    mtca2|mtcb2|mtpublisher2) DB=mtcmeta_44947_4_2_0_3 ;;
    incidents_sa|incidents_sa_admin) DB=incidents_sa ;;
  esac

  echo "${DB_USER}@tcp(${DB_ADDR})/${DB}" > "${DIR}/${DB_USER}_dburl"
done
