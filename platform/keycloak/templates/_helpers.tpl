{{- define "keycloak.labels" -}}
app.kubernetes.io/name: {{ . }}
{{- end -}}

{{- /* The clients of the consumer and those of the platform services. */ -}}
{{- define "keycloak.clients" -}}
{{- dict "clients" (concat (.Values.platformClients | default list) (.Values.clients | default list)) | toYaml -}}
{{- end -}}

{{- define "keycloak.restricted" -}}
allowPrivilegeEscalation: false
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "keycloak.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ . }}
runAsGroup: {{ . }}
fsGroup: {{ . }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "keycloak.placement" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.priorityClassName }}
priorityClassName: {{ . }}
{{- end }}
{{- end -}}

{{- /* Names go into Secret names and file names. Fails on a bad or repeated one; pass (dict "kind" "users" "name" . "seen" list). */ -}}
{{- define "keycloak.checkName" -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" .name) -}}
  {{- fail (printf "%s[%s]: use only lower case letters, digits and dashes" .kind .name) -}}
{{- end -}}
{{- if has .name .seen -}}
  {{- fail (printf "%s[%s] is listed twice" .kind .name) -}}
{{- end -}}
{{- end -}}

{{- /* A wildcard anywhere else lets a code go to a host or path that nobody declared. */ -}}
{{- define "keycloak.checkUri" -}}
{{- if and (contains "*" .uri) (not (regexMatch "^[a-z][a-z0-9+.-]*://[^/*?#]+/([^*?#]*/)?\\*$" .uri)) -}}
  {{- fail (printf "clients[%s]: %q: a * is allowed only as the last path segment" .id .uri) -}}
{{- end -}}
{{- end -}}

{{- /* The realm file of keycloak-config-cli. It holds no secret: $(file:) is filled in at the import. */ -}}
{{- define "keycloak.realm" -}}
{{- $groups := list -}}
{{- $users := list -}}
{{- $names := list -}}
{{- range .Values.users -}}
  {{- $name := required "each user needs a name" .name -}}
  {{- include "keycloak.checkName" (dict "kind" "users" "name" $name "seen" $names) -}}
  {{- $names = append $names $name -}}
  {{- $memberOf := list -}}
  {{- range .groups | default list -}}
    {{- $groups = append $groups . -}}
    {{- $memberOf = append $memberOf (printf "/%s" .) -}}
  {{- end -}}
  {{- $users = append $users (dict
    "username" $name
    "email" (required (printf "users[%s] needs an email" $name) .email)
    "emailVerified" true
    "firstName" (.firstName | default $name)
    "lastName" (.lastName | default $name)
    "enabled" (ne (toString .enabled) "false")
    "groups" $memberOf
    "realmRoles" (list "declared-user")
    "credentials" (list (dict "type" "password" "userLabel" "initial" "temporary" true "value" (printf "$(file:UTF-8:/passwords/%s)" $name)))) -}}
{{- end -}}
{{- $groupList := list -}}
{{- range $groups | uniq | sortAlpha -}}
  {{- $groupList = append $groupList (dict "name" .) -}}
{{- end -}}
{{- $clients := list -}}
{{- $ids := list -}}
{{- range (include "keycloak.clients" . | fromYaml).clients -}}
  {{- $id := required "each client needs a clientId" .clientId -}}
  {{- include "keycloak.checkName" (dict "kind" "clients" "name" $id "seen" $ids) -}}
  {{- $ids = append $ids $id -}}
  {{- range concat (.redirectUris | default list) (.postLogoutRedirectUris | default list) -}}
    {{- include "keycloak.checkUri" (dict "id" $id "uri" .) -}}
  {{- end -}}
  {{- $clients = append $clients (dict
    "clientId" $id
    "enabled" true
    "protocol" "openid-connect"
    "publicClient" false
    "secret" (printf "$(file:UTF-8:/client-secrets/%s)" $id)
    "standardFlowEnabled" true
    "implicitFlowEnabled" false
    "directAccessGrantsEnabled" false
    "serviceAccountsEnabled" false
    "redirectUris" (required (printf "clients[%s] needs redirectUris" $id) .redirectUris)
    "attributes" (dict "post.logout.redirect.uris" (join "##" (.postLogoutRedirectUris | default list)))
    "defaultClientScopes" (list "web-origins" "acr" "roles" "basic" "profile" "email" "groups")) -}}
{{- end -}}
{{- $mapper := dict
  "name" "groups"
  "protocol" "openid-connect"
  "protocolMapper" "oidc-group-membership-mapper"
  "config" (dict "claim.name" "groups" "full.path" "false" "id.token.claim" "true" "access.token.claim" "true" "userinfo.token.claim" "true" "introspection.token.claim" "true") -}}
{{- dict
  "realm" .Values.realm
  "enabled" true
  "sslRequired" "external"
  "bruteForceProtected" true
  "roles" (dict "realm" (list (dict "name" "declared-user" "description" "A user of the values. A user with this role who leaves the values is deleted.")))
  "clientScopes" (list (dict "name" "groups" "protocol" "openid-connect" "attributes" (dict "include.in.token.scope" "true") "protocolMappers" (list $mapper)))
  "clients" $clients
  "groups" $groupList
  "users" $users
  | toPrettyJson -}}
{{- end -}}
