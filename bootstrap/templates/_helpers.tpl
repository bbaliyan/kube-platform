{{- define "platform.nodeSelector" -}}
{{- with .Values.platformNodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{- define "platform.placement" -}}
{{- include "platform.nodeSelector" . }}
priorityClassName: platform
{{- end }}

{{/* Non-empty when Argo CD signs users in through Keycloak: a group has a role. */}}
{{- define "platform.argocdSso" -}}
{{- with .Values.keycloak }}
{{- if and .enabled (or .argocd.adminGroup .argocd.readOnlyGroup) }}true{{ end }}
{{- end }}
{{- end }}

{{/* Non-empty when Grafana signs users in through Keycloak: a group has a role. */}}
{{- define "platform.grafanaSso" -}}
{{- with .Values.keycloak }}
{{- if and .enabled (or .grafana.adminGroup .grafana.viewerGroup) }}true{{ end }}
{{- end }}
{{- end }}

{{/* Values of platform/observability for the sign-in of Grafana through Keycloak. */}}
{{- define "platform.grafanaKeycloak" -}}
{{- range list .Values.keycloak.grafana.adminGroup .Values.keycloak.grafana.viewerGroup }}
{{- with . }}{{ include "platform.checkGroup" . }}{{ end }}
{{- end }}
{{- dict
  "url" (printf "https://grafana.%s" (include "platform.fqdnSuffix" .))
  "issuer" (printf "https://%s/realms/%s" (include "platform.keycloakHost" .) .Values.keycloak.realm)
  "privateCa" (ne (include "platform.issuerCa" .) "public")
  "adminGroup" .Values.keycloak.grafana.adminGroup
  "viewerGroup" .Values.keycloak.grafana.viewerGroup
  | toYaml }}
{{- end }}

{{- define "platform.keycloakHost" -}}
{{- .Values.keycloak.host | default (printf "sso.%s" (include "platform.fqdnSuffix" .)) -}}
{{- end }}

{{/* The CA that verifies https://<keycloak.host>: "platform", "public" or a base64 PEM. */}}
{{- define "platform.issuerCa" -}}
{{- .Values.keycloak.issuerCa | default (ternary "public" "platform" (eq .Values.certMode "acme")) -}}
{{- end }}

{{/*
The CA that the keycloak chart copies to the namespaces of the services that sign users in, as
trust-manager sources. No namespace when the public CAs verify the host.
*/}}
{{- define "platform.keycloakCaBundle" -}}
{{- $ca := include "platform.issuerCa" . }}
{{- $namespaces := list }}
{{- $sources := list }}
{{- if include "platform.argocdSso" . }}{{ $namespaces = append $namespaces "argocd" }}{{ end }}
{{- if include "platform.grafanaSso" . }}{{ $namespaces = append $namespaces "prometheus" }}{{ end }}
{{- if eq $ca "public" }}
{{- $namespaces = list }}
{{- else if ne $ca "platform" }}
{{- $sources = list (dict "inLine" ($ca | b64dec)) }}
{{- else if eq .Values.certMode "byo" }}
{{- $sources = list (dict "secret" (dict "name" "byo-ca-tls" "key" "tls.crt")) }}
{{- with .Values.trustedCaPemB64 }}{{ $sources = append $sources (dict "inLine" (. | b64dec)) }}{{ end }}
{{- else }}
{{- $sources = list (dict "secret" (dict "name" "platform-ca" "key" "ca.crt")) }}
{{- end }}
{{- dict "namespaces" $namespaces "sources" $sources | toYaml }}
{{- end }}

{{- define "platform.fqdnSuffix" -}}
{{- required "clusterFqdnSuffix is required for sign-in through Keycloak" .Values.clusterFqdnSuffix -}}
{{- end }}

{{/* A group name goes into policy lines and expressions, so it holds no quote and no comma. */}}
{{- define "platform.checkGroup" -}}
{{- if regexMatch `[,'"
]` . }}{{ fail (printf "group %q: do not use a comma or a quote in a group name" .) }}{{ end -}}
{{- end }}

{{/* configs of the argo-cd chart for the sign-in through Keycloak. */}}
{{- define "platform.argocdSsoConfigs" -}}
{{- $issuer := printf "https://%s/realms/%s" (include "platform.keycloakHost" .) .Values.keycloak.realm }}
{{- $oidc := dict
  "name" "Keycloak"
  "issuer" $issuer
  "clientID" "argocd"
  "clientSecret" "$keycloak-client-argocd:client-secret"
  "refreshTokenThreshold" "2m"
  "logoutURL" (printf "%s/protocol/openid-connect/logout?id_token_hint={{token}}&post_logout_redirect_uri={{logoutRedirectURL}}" $issuer) }}
{{- $policy := "" }}
{{- range $role, $group := dict "admin" .Values.keycloak.argocd.adminGroup "readonly" .Values.keycloak.argocd.readOnlyGroup }}
{{- with $group }}
{{- include "platform.checkGroup" . }}
{{- $policy = printf "%sg, %s, role:%s\n" $policy . $role }}
{{- end }}
{{- end }}
{{- dict
  "cm" (dict "url" (printf "https://argocd.%s" (include "platform.fqdnSuffix" .)) "oidc.config" (toYaml $oidc))
  "rbac" (dict "policy.default" "" "scopes" "[groups]" "policy.keycloak.csv" $policy)
  | toYaml }}
{{- end }}

{{/* The clients of the platform services that sign in through Keycloak. */}}
{{- define "platform.keycloakClients" -}}
{{- $clients := list }}
{{- if include "platform.argocdSso" . }}
{{- $url := printf "https://argocd.%s" (include "platform.fqdnSuffix" .) }}
{{- $argocd := dict
  "clientId" "argocd"
  "redirectUris" (list (printf "%s/auth/callback" $url))
  "postLogoutRedirectUris" (list $url)
  "secretNamespace" "argocd"
  "secretLabels" (dict "app.kubernetes.io/part-of" "argocd") }}
{{- $clients = append $clients $argocd }}
{{- end }}
{{- if include "platform.grafanaSso" . }}
{{- $url := printf "https://grafana.%s" (include "platform.fqdnSuffix" .) }}
{{- $clients = append $clients (dict
  "clientId" "grafana"
  "redirectUris" (list (printf "%s/login/generic_oauth" $url))
  "postLogoutRedirectUris" (list (printf "%s/login" $url))
  "secretNamespace" "prometheus") }}
{{- end }}
{{- dict "clients" $clients | toYaml }}
{{- end }}

{{/*
Second source of a component Application: the workloads repo, referenced as
$workloads so the component can read platform-values/<component>.yaml from it.
Rendered only when the cluster has a workloads repo.
*/}}
{{- define "platform.workloadsSource" -}}
repoURL: {{ .Values.workloadsRepoURL | quote }}
targetRevision: {{ .Values.workloadsRevision | quote }}
ref: workloads
{{- end }}

{{/*
helm: lines that read platform-values/<component>.yaml, from the repo root and then from the
workloads path, which wins. Pass (dict "root" $ "component" "<name>").
*/}}
{{- define "platform.workloadsValueFile" -}}
{{- $path := trimAll "/" (clean (.root.Values.workloadsPath | default ".")) -}}
valueFiles:
  - $workloads/platform-values/{{ .component }}.yaml
{{- if ne $path "." }}
  - $workloads/{{ $path }}/platform-values/{{ .component }}.yaml
{{- end }}
ignoreMissingValueFiles: true
{{- end }}

{{/*
Pod identity (IRSA) without a webhook. The role ARN of one workload, or an empty
string when pod identity is off or that workload has no role. Pass
(dict "root" $ "role" "<key under awsPodIdentity.roles>").
*/}}
{{- define "platform.awsRole" -}}
{{- if .root.Values.awsPodIdentity.enabled -}}
{{- index .root.Values.awsPodIdentity.roles .role -}}
{{- end -}}
{{- end }}

{{/* The projected token the workload exchanges for AWS credentials. */}}
{{- define "platform.awsTokenVolume" -}}
- name: aws-pod-identity
  projected:
    sources:
      - serviceAccountToken:
          audience: sts.amazonaws.com
          expirationSeconds: 86400
          path: token
{{- end }}

{{- define "platform.awsTokenMount" -}}
- name: aws-pod-identity
  mountPath: /var/run/secrets/aws-pod-identity
  readOnly: true
{{- end }}

{{/* Env list items for a workload; pass (dict "root" $ "role" "<ARN>"). */}}
{{- define "platform.awsTokenEnv" -}}
- name: AWS_ROLE_ARN
  value: {{ .role | quote }}
- name: AWS_WEB_IDENTITY_TOKEN_FILE
  value: /var/run/secrets/aws-pod-identity/token
- name: AWS_REGION
  value: {{ required "awsRegion must be set when awsPodIdentity is enabled" .root.Values.awsRegion | quote }}
{{- end }}
