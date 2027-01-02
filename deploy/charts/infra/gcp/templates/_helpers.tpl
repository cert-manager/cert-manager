{{- define "cert-manager-gcp-infra.accountID" -}}
{{- $releaseID := list .Values.projectId .Release.Namespace .Release.Name | toJson | sha256sum | trunc 16 -}}
{{- default (printf "cm-dns01-%s" $releaseID) .Values.googleServiceAccount.id -}}
{{- end -}}

{{- define "cert-manager-gcp-infra.accountName" -}}
{{- $projectHash := .Values.projectId | sha256sum | trunc 12 -}}
{{- printf "%s-%s" (include "cert-manager-gcp-infra.accountID" .) $projectHash -}}
{{- end -}}

{{- define "cert-manager-gcp-infra.roleID" -}}
{{- printf "%s_dns01" (include "cert-manager-gcp-infra.accountID" . | replace "-" "_") -}}
{{- end -}}

{{- define "cert-manager-gcp-infra.bindingName" -}}
{{- $root := index . 0 -}}
{{- $bindingHash := rest . | toJson | sha256sum | trunc 16 -}}
{{- printf "%s-%s" ($root.Release.Name | trunc 46 | trimSuffix "-") $bindingHash -}}
{{- end -}}

{{- define "cert-manager-gcp-infra.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
app.kubernetes.io/name: {{ .Chart.Name | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}
