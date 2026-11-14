#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

chart="${CHART:-controller/deploy/charts/controller}"
failures=0

want() {
  local label="$1" pattern="$2" rendered="$3"
  if grep -Fq -- "${pattern}" <<<"${rendered}"; then
    printf '  ok    %s\n' "${label}"
  else
    printf '  FAIL  %s\n' "${label}" >&2
    failures=$((failures + 1))
  fi
}

absent() {
  local label="$1" pattern="$2" rendered="$3"
  if grep -Fq -- "${pattern}" <<<"${rendered}"; then
    printf '  FAIL  %s\n' "${label}" >&2
    failures=$((failures + 1))
  else
    printf '  ok    %s\n' "${label}"
  fi
}

# count <description> <pattern> <expected count> <rendered>
count() {
  local got
  got="$(grep -Fc -- "$2" <<<"$4" || true)"
  if [[ "${got}" == "$3" ]]; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s (expected %s, got %s)\n' "$1" "$3" "${got}" >&2
    failures=$((failures + 1))
  fi
}

probes=(
  --set livenessProbe.httpGet.path=/healthz --set livenessProbe.httpGet.port=http
  --set readinessProbe.httpGet.path=/readyz --set readinessProbe.httpGet.port=http
)

plain="$(helm template cwe "${chart}" "${probes[@]}")"
absent "plain: no TLS env" 'SERVER_TLS_CERT_FILE' "${plain}"
absent "plain: no TLS volume" 'name: api-tls' "${plain}"
absent "plain: probes keep the default scheme" 'scheme: HTTPS' "${plain}"
count "plain: both probes are httpGet" 'httpGet:' 2 "${plain}"

tls="$(helm template cwe "${chart}" "${probes[@]}" --set apiTLS.secretName=nvke-api-tls)"
want "tls: Secret volume" 'secretName: nvke-api-tls' "${tls}"
want "tls: mount" 'mountPath: /etc/nvke/api-tls' "${tls}"
want "tls: cert env" 'value: /etc/nvke/api-tls/tls.crt' "${tls}"
want "tls: key env" 'value: /etc/nvke/api-tls/tls.key' "${tls}"
absent "tls: no client CA env" 'SERVER_TLS_CLIENT_CA_FILE' "${tls}"
count "tls: both probes use scheme HTTPS" 'scheme: HTTPS' 2 "${tls}"
want "tls: Secret reload annotation" 'secret.reloader.stakater.com/reload: "nvke-api-tls"' "${tls}"

mtls="$(helm template cwe "${chart}" "${probes[@]}" --set apiTLS.secretName=nvke-api-tls --set apiTLS.clientCASecretName=nvke-api-client-ca)"
want "mtls: client CA Secret volume" 'secretName: nvke-api-client-ca' "${mtls}"
want "mtls: client CA env" 'value: /etc/nvke/api-client-ca/ca.crt' "${mtls}"
count "mtls: both probes are tcpSocket" 'tcpSocket:' 2 "${mtls}"
absent "mtls: no httpGet probe the kubelet cannot pass" 'httpGet:' "${mtls}"

if helm template cwe "${chart}" --set apiTLS.clientCASecretName=nvke-api-client-ca >/dev/null 2>&1; then
  printf '  FAIL  client CA without secretName must fail the render\n' >&2
  failures=$((failures + 1))
else
  printf '  ok    client CA without secretName fails the render\n'
fi

if ((failures > 0)); then
  exit 1
fi
