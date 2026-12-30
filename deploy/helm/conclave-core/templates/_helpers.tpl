{{- define "conclave-core.env" -}}
- name: CONCLAVE_APP_DB_URL
  value: "postgresql://{{ .Values.database.user }}@{{ .Values.database.host }}:{{ .Values.database.port }}/{{ .Values.database.name }}"
- name: CONCLAVE_APP_DB_IAM
  value: {{ ternary "1" "0" .Values.database.iamAuth | quote }}
- name: CONCLAVE_APP_DB_HOST
  value: {{ .Values.database.host | quote }}
- name: CONCLAVE_APP_DB_PORT
  value: {{ .Values.database.port | quote }}
- name: CONCLAVE_APP_DB_USER
  value: {{ .Values.database.user | quote }}
- name: CONCLAVE_SERVICE_AUTH
  value: {{ .Values.serviceAuth.mode | quote }}
- name: CONCLAVE_ALLOWED_CALLERS
  value: {{ .Values.serviceAuth.allowedCallers | quote }}
- name: CONCLAVE_PROJECTED_TOKEN
  value: /var/run/secrets/conclave/token
- name: CONCLAVE_LABEL_MODE
  value: {{ .Values.labelMode | quote }}
- name: CONCLAVE_BROKER_ISSUER
  value: {{ .Values.broker.issuer | quote }}
- name: CONCLAVE_MCP_AUDIENCE_BASE
  value: {{ .Values.broker.mcpAudienceBase | quote }}
- name: CONCLAVE_TASK_TOKEN_TTL
  value: {{ .Values.broker.tokenTtlSeconds | quote }}
- name: CONCLAVE_BROKER_KMS_KEY_ID
  value: {{ .Values.broker.kmsKeyId | quote }}
- name: CONCLAVE_AUDIT_BASE
  value: {{ .Values.audit.base | quote }}
{{- if .Values.audit.surveillanceWebhookUrl }}
- name: CONCLAVE_SURVEILLANCE_WEBHOOK_URL
  value: {{ .Values.audit.surveillanceWebhookUrl | quote }}
{{- end }}
{{- if .Values.scim.tokenSecret }}
- name: CONCLAVE_SCIM_TOKEN
  valueFrom: { secretKeyRef: { name: {{ .Values.scim.tokenSecret }}, key: token } }
{{- end }}
{{- if .Values.scim.emailDomain }}
- name: CONCLAVE_EMAIL_DOMAIN
  value: {{ .Values.scim.emailDomain | quote }}
{{- end }}
{{- if and .Values.secrets .Values.secrets.encryptionKeySecret }}
- name: CONCLAVE_SECRET_ENC_KEY
  valueFrom: { secretKeyRef: { name: {{ .Values.secrets.encryptionKeySecret }}, key: key } }
{{- end }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ .Values.otel.endpoint | quote }}
{{- with .Values.edgeUrl }}
- name: CONCLAVE_EDGE_URL
  value: {{ . | quote }}
{{- end }}
{{- end -}}

{{/* Settings only the session service needs: the first super admin, and sending things to people. */}}
{{- define "conclave-core.notifyEnv" -}}
{{- if .Values.firstSuperAdmin }}
- name: CONCLAVE_FIRST_SUPER_ADMIN
  value: {{ .Values.firstSuperAdmin | quote }}
{{- end }}
{{- with .Values.notifications }}
{{- if .publicUrl }}
- name: CONCLAVE_PUBLIC_URL
  value: {{ .publicUrl | quote }}
{{- end }}
{{- if not (kindIs "invalid" .webhookHosts) }}
- name: CONCLAVE_BRIDGE_WEBHOOK_HOSTS
  value: {{ .webhookHosts | quote }}
{{- end }}
{{- if .push.vapidSecret }}
- name: CONCLAVE_VAPID_PRIVATE_KEY
  valueFrom: { secretKeyRef: { name: {{ .push.vapidSecret }}, key: key } }
- name: CONCLAVE_VAPID_SUBJECT
  value: {{ required "notifications.push.subject is needed with vapidSecret" .push.subject | quote }}
{{- end }}
{{- if .email.from }}
- name: CONCLAVE_EMAIL_FROM
  value: {{ .email.from | quote }}
{{- if .email.ses }}
- name: CONCLAVE_NOTIFY_EMAIL
  value: ses
{{- else if .email.smtp.host }}
- name: CONCLAVE_SMTP_HOST
  value: {{ .email.smtp.host | quote }}
- name: CONCLAVE_SMTP_PORT
  value: {{ .email.smtp.port | quote }}
- name: CONCLAVE_SMTP_TLS
  value: {{ .email.smtp.tls | quote }}
{{- if .email.smtp.credentialsSecret }}
- name: CONCLAVE_SMTP_USER
  valueFrom: { secretKeyRef: { name: {{ .email.smtp.credentialsSecret }}, key: username } }
- name: CONCLAVE_SMTP_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ .email.smtp.credentialsSecret }}, key: password } }
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}
