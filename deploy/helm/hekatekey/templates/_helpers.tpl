{{/*
Expand the name of the chart.
*/}}
{{- define "hekatekey.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "hekatekey.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "hekatekey.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "hekatekey.labels" -}}
helm.sh/chart: {{ include "hekatekey.chart" . }}
{{ include "hekatekey.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "hekatekey.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hekatekey.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "hekatekey.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "hekatekey.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Name of the headless Service used for direct per-pod addressing (e.g. unseal).
*/}}
{{- define "hekatekey.headlessServiceName" -}}
{{- printf "%s-headless" (include "hekatekey.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Whether the headless Service should be rendered: defaults to enabled only when
`unsealSecretName` is empty (so sealed NotReady pods remain addressable for
per-pod unsealing), and disabled when unattended unsealing is configured. Set
`service.headless.enabled` explicitly to `true` or `false` to override.
*/}}
{{- define "hekatekey.headlessEnabled" -}}
{{- if kindIs "bool" .Values.service.headless.enabled -}}
{{- if .Values.service.headless.enabled -}}true{{- end -}}
{{- else if not .Values.unsealSecretName -}}
true
{{- end -}}
{{- end }}

{{/*
Protocol scheme spoken by the Hekatekey listener (`https` when native TLS is
enabled via `server.tls.secretName`, otherwise `http`).
*/}}
{{- define "hekatekey.scheme" -}}
{{- if .Values.server.tls.secretName -}}https{{- else -}}http{{- end -}}
{{- end }}

{{/*
Render a liveness/readiness probe, defaulting `httpGet.scheme` to `HTTPS`
whenever native TLS is enabled and the caller has not set an explicit scheme.
*/}}
{{- define "hekatekey.renderProbe" -}}
{{- $probe := deepCopy .probe -}}
{{- if and .tlsEnabled (hasKey $probe "httpGet") (not (hasKey $probe.httpGet "scheme")) -}}
{{- $_ := set $probe.httpGet "scheme" "HTTPS" -}}
{{- end -}}
{{- toYaml $probe -}}
{{- end }}
