{{/* A component's own storage class, else the shared one. Empty = the cluster default. */}}
{{- define "platform.storageClassName" -}}
{{- .own | default .shared -}}
{{- end }}

{{- define "platform.nodeSelector" -}}
{{- with .Values.platformNodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
The metricRelabelings list of one control-plane ServiceMonitor: the chart's own
defaults, then one rule that drops the preset's regexes and extraDropMetrics.
*/}}
{{- define "platform.controlPlaneMetricRelabelings" -}}
{{- $data := .root.Files.Get "drop-unused-control-plane-metrics.yaml" | fromYaml -}}
{{- $regexes := list -}}
{{- if .root.Values.prometheus.dropUnusedControlPlaneMetrics -}}
{{- $regexes = concat $data.all (get $data .component) -}}
{{- if ne .component "kubeEtcd" -}}
{{- $regexes = concat $regexes $data.kubernetes -}}
{{- end -}}
{{- end -}}
{{- range .root.Values.prometheus.extraDropMetrics -}}
{{- $_ := mustRegexMatch . "" -}}
{{- end -}}
{{- $regexes = concat $regexes (.root.Values.prometheus.extraDropMetrics | default list) -}}
{{- $rules := concat (get $data.chartDefaults .component | default list) (list (dict "action" "drop" "sourceLabels" (list "__name__") "regex" (join "|" $regexes))) -}}
{{- toYaml $rules -}}
{{- end }}

{{/* True when any control-plane drop rule is wanted. */}}
{{- define "platform.dropsControlPlaneMetrics" -}}
{{- if or .Values.prometheus.dropUnusedControlPlaneMetrics .Values.prometheus.extraDropMetrics -}}true{{- end -}}
{{- end }}

{{/*
grafana.ini for the sign-in through Keycloak.
*/}}
{{- define "platform.grafanaKeycloakIni" -}}
{{- $roles := list }}
{{- with .adminGroup }}{{ $roles = append $roles (printf "contains(groups[*], '%s') && 'Admin'" .) }}{{ end }}
{{- with .viewerGroup }}{{ $roles = append $roles (printf "contains(groups[*], '%s') && 'Viewer'" .) }}{{ end }}
{{- $endpoint := printf "%s/protocol/openid-connect" .issuer }}
{{- $oauth := dict
    "enabled" true
    "name" "Keycloak"
    "client_id" "grafana"
    "scopes" "openid email profile groups"
    "login_attribute_path" "preferred_username"
    "auth_url" (printf "%s/auth" $endpoint)
    "token_url" (printf "%s/token" $endpoint)
    "api_url" (printf "%s/userinfo" $endpoint)
    "use_pkce" true
    "allow_sign_up" true
    "role_attribute_path" (join " || " $roles)
    "role_attribute_strict" true
    "signout_redirect_url" (printf "%s/logout?client_id=grafana&post_logout_redirect_uri=%s" $endpoint (urlquery (printf "%s/login" .url))) }}
{{- if .privateCa }}{{ $_ := set $oauth "tls_client_ca" "/etc/grafana/keycloak-ca/ca.crt" }}{{ end }}
{{- dict "server" (dict "root_url" (printf "%s/" .url)) "auth.generic_oauth" $oauth | toYaml }}
{{- end }}
