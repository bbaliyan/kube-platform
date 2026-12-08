#!/usr/bin/env bash
# Deletes each user who left the values. A script is needed because keycloak-config-cli creates and updates
# users but cannot delete one ("Purging users isn't supported", still so in release 6.6.0), and the realm import
# of Keycloak skips a realm that exists. It touches only users with the role declared-user, which the realm file
# gives to each declared user, so accounts made by hand or by an identity provider stay.
# The image has bash and kcadm.sh, but no grep, sed or awk.
set -euo pipefail

kcadm() { /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }

kcadm config credentials --server "$KEYCLOAK_URL" --realm master --user admin

if ! users="$(kcadm get roles/declared-user/users -r "$REALM" -q max=100000 \
    --fields id,username --format csv --noquotes 2>/tmp/error)"; then
  error="$(</tmp/error)"
  # A new cluster: the import that follows creates the realm and the role.
  [[ ${error,,} == *"not found"* || ${error,,} == *"could not find"* ]] && exit 0
  echo "$error" >&2
  exit 1
fi

# An empty list is more likely a mistake in the values than the wish to delete every account.
if [[ -z ${DECLARED_USERS// /} && -n $users ]]; then
  echo "keycloak.users is empty, but the realm has declared users. Nothing is deleted." >&2
  echo "To block users, keep their entries and set enabled: false." >&2
  exit 1
fi

while IFS=, read -r id username; do
  if [[ -n $id && " $DECLARED_USERS " != *" $username "* ]]; then
    echo "delete the removed user $username"
    kcadm delete "users/$id" -r "$REALM"
  fi
done <<<"$users"
