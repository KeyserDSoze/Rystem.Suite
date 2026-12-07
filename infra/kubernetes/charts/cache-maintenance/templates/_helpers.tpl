{{- define "maintenance.name" -}}
{{- if gt (len .Release.Name) 52 -}}{{ fail "release name must be at most 52 characters for a CronJob" }}{{- end -}}
{{- .Release.Name -}}
{{- end -}}

{{- define "maintenance.labels" -}}
app.kubernetes.io/name: rsuite-cache-maintenance
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "maintenance.validate" -}}
{{- if not (kindIs "bool" .Values.enabled) -}}{{ fail "enabled must be boolean" }}{{- end -}}
{{- if not (kindIs "bool" .Values.suspend) -}}{{ fail "suspend must be boolean" }}{{- end -}}
{{- if not (kindIs "bool" .Values.activationApproved) -}}{{ fail "activationApproved must be boolean" }}{{- end -}}
{{- if and (not .Values.suspend) (not .Values.activationApproved) -}}{{ fail "unsuspending requires explicit activationApproved=true after review" }}{{- end -}}
{{- $repository := required "image.repository is required" .Values.image.repository -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9./:_-]*[a-z0-9]$" $repository) -}}{{ fail "image.repository must be a repository without a digest or whitespace" }}{{- end -}}
{{- if contains ":" (last (splitList "/" $repository)) -}}{{ fail "image.repository must not include a tag" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (default "" .Values.image.digest)) -}}{{ fail "image.digest must be an immutable sha256 digest" }}{{- end -}}
{{- $secret := required "secretName is required" .Values.secretName -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" $secret) -}}{{ fail "secretName must be a Kubernetes name" }}{{- end -}}
{{- range $name, $peer := dict "postgres" .Values.postgres "dns" .Values.dns -}}
  {{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (default "" $peer.namespace)) -}}{{ fail (printf "%s.namespace must be explicit" $name) }}{{- end -}}
  {{- if or (not (kindIs "map" $peer.podLabels)) (empty $peer.podLabels) -}}{{ fail (printf "%s.podLabels must be a nonempty map" $name) }}{{- end -}}
  {{- range $key, $value := $peer.podLabels -}}
    {{- if or (empty $key) (not (kindIs "string" $value)) (empty $value) -}}{{ fail (printf "%s.podLabels must contain nonempty string labels" $name) }}{{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "maintenance.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "maintenance.resources" -}}
requests:
  cpu: 100m
  memory: 32Mi
limits:
  cpu: "1"
  memory: 128Mi
{{- end -}}
