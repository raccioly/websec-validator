#!/usr/bin/env bash
# Refresh the local EPSS + CISA-KEV cache that websec's exploitability enricher reads.
#
# This is the ONLY network step in the exploitability feature — websec itself stays offline and
# read-only; it just JOINs whatever cache this script leaves on disk. Run it periodically (e.g. a
# daily cron / CI cache step). Both sources are free, public, and require no auth.
#
#   EPSS  — FIRST.org daily "epss_scores-current.csv.gz"  (exploit probability per CVE)
#   KEV   — CISA "known_exploited_vulnerabilities.json"   (vulns known-exploited in the wild)
#
# Cache location (first match): $WEBSEC_ENRICH_DIR, else ${XDG_CACHE_HOME:-~/.cache}/websec
set -euo pipefail

CACHE_DIR="${WEBSEC_ENRICH_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/websec}"
mkdir -p "$CACHE_DIR"
TMP_DIR="$(mktemp -d "${CACHE_DIR}/.refresh.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

EPSS_URL="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

echo "websec: refreshing EPSS + KEV cache → $CACHE_DIR"

# --- EPSS (gzipped CSV; header lines begin with '#model_version', then a 'cve,epss,percentile' row) ---
if curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 "$EPSS_URL" -o "$TMP_DIR/epss.csv.gz" \
    && gunzip -c "$TMP_DIR/epss.csv.gz" > "$TMP_DIR/epss.csv"; then
  mv -f "$TMP_DIR/epss.csv" "$CACHE_DIR/epss.csv"
  epss_rows=$(grep -c '^CVE-' "$CACHE_DIR/epss.csv" || true)
  echo "  EPSS:  $epss_rows CVEs  ($CACHE_DIR/epss.csv)"
else
  echo "  EPSS:  download/decompress FAILED (leaving any existing cache in place)" >&2
fi

# --- CISA KEV (JSON) ---
if curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 "$KEV_URL" -o "$TMP_DIR/kev.json"; then
  mv -f "$TMP_DIR/kev.json" "$CACHE_DIR/kev.json"
  kev_n=$(grep -c '"cveID"' "$CACHE_DIR/kev.json" || true)
  echo "  KEV:   $kev_n known-exploited CVEs  ($CACHE_DIR/kev.json)"
else
  echo "  KEV:   download FAILED (leaving any existing cache in place)" >&2
fi

echo "websec: done. CVE findings will now carry EPSS probability + KEV flags."
