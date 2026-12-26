{{- define "app.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/part-of: patchproof
{{- end }}
{{- define "app.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
{{- end }}
{{- define "app.image" -}}
{{- required "image.registry is set by the Argo CD Application (scripts/p5.sh)" .Values.image.registry -}}/{{ .Values.image.repository }}@{{ required "image.digest (deploy/apps/patchproof-k8s-app/values.yaml)" .Values.image.digest }}
{{- end }}
