# Bug Bounty Recon Toolkit

A complete offensive-recon package: three large, deduplicated wordlists plus a suite of content-validated true-positive scanners. Built for `ffuf` fuzzing followed by `httpx` verification, with the core design principle that **a `200 OK` alone is never enough — the response body must match the format expected for that endpoint before anything is reported as a finding.**

> **Authorized testing only.** Use these tools exclusively against targets you have explicit written permission to test (bug bounty scope, signed pentest engagement, or your own systems). Rate-limit your scans and respect program rules.

---

## Contents

### Wordlists

| File | Entries | Format | Purpose |
|---|---|---|---|
| `ultimate-bugbounty-wordlist.txt` | 90,731 | `/path` | All-purpose discovery: CVE paths, Swagger/OpenAPI, GraphQL, admin consoles, Atlassian, SSRF/cloud-metadata, sensitive files, CMS, REST-API combos |
| `cve-bugbounty-discovery.txt` | 90,004 | `/path` | CVE-focused paths (2019–2026) plus deep REST/IDOR/actuator enumeration |
| `signup-wordlist.txt` | 81,335 | `:port/path` | Signup/registration/admin-console pages across 40+ ports |

### Scripts

| File | Lines | Purpose |
|---|---|---|
| `bb-content-verify.sh` | 432 | **Main scanner.** 43 per-endpoint content validators + soft-404 rejection |
| `bb-signup-verify.sh` | 285 | Validates signup forms / admin consoles via HTML form-element detection |
| `bb-smart-probe.sh` | 221 | Swagger/actuator/metrics/GraphQL detector with severity classification |
| `bb-httpx-parser.sh` | 293 | Generic httpx JSON parser |
| `bb-oneliner.sh` | 10 | One-liner form of the content scanner (takes input/output args) |
| `oneliner.sh` | 9 | Bare copy-paste one-liner |

### Requirements

- [`ffuf`](https://github.com/ffuf/ffuf) — fuzzing
- [`httpx`](https://github.com/projectdiscovery/httpx) (ProjectDiscovery) — HTTP probing
- [`jq`](https://github.com/jqlang/jq) 1.6+ — JSON processing

```bash
go install github.com/ffuf/ffuf/v2@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
sudo apt install jq          # Debian/Kali
```
```
-fw 31        # filter by word count
-fl 1         # filter by line count
-fc 200       # filter by status code (not useful here, everything is 200)
-fr 'regex'   # filter by regex in the response body
```
---

## Part 1 — ffuf Usage

### Path-format wordlists (`/path`)

For `ultimate-bugbounty-wordlist.txt` and `cve-bugbounty-discovery.txt`, the `FUZZ` keyword goes where the path belongs:

```bash
ffuf -u https://target.com/FUZZ \
     -w ultimate-bugbounty-wordlist.txt \
     -mc 200,201,204,301,302,307,401,403,405,500 \
     -t 50 -rate 100 \
     -o ffuf-ultimate.json -of json
```

Key flags:

- `-mc` — match these status codes. Include `401,403` so you catch protected-but-present endpoints (those are still findings).
- `-t 50` — 50 concurrent threads. Drop to `20` for fragile targets.
- `-rate 100` — cap at 100 req/s to avoid bans and WAF triggers.
- `-o … -of json` — write JSON output so the scanners can consume it.

### Filtering out soft-404s at the ffuf stage

Many targets return `200 OK` for everything. Auto-calibration and response filtering remove that noise before it reaches the scanner:

```bash
ffuf -u https://target.com/FUZZ \
     -w cve-bugbounty-discovery.txt \
     -mc all -fc 404 \
     -ac \
     -t 50 -rate 100 \
     -o ffuf-cve.json -of json
```

- `-ac` — auto-calibration: ffuf sends random junk paths first, learns the "not found" fingerprint, and filters matching responses automatically.
- `-mc all -fc 404` — match everything except hard 404s.
- Add manual filters when a target pads responses: `-fs 1234` (filter size), `-fw 45` (filter word count), `-fl 20` (filter line count).

### Port-format wordlist (`:port/path`)

`signup-wordlist.txt` entries look like `:8080/secure/Signup!default.jspa`. The `FUZZ` keyword goes **directly after the host** with no slash:

```bash
ffuf -u https://target.comFUZZ \
     -w signup-wordlist.txt \
     -mc 200,301,302,401,403 \
     -t 50 -rate 100 \
     -o ffuf-signup.json -of json
```

Note there is no `/` between `target.com` and `FUZZ` — the wordlist supplies the `:port/path` itself. Entries without a leading `:` fall back to the default 80/443 port.

### Recommended full workflow

```bash
# 1. Fuzz with the ultimate list, JSON output, auto-calibrated
ffuf -u https://target.com/FUZZ \
     -w ultimate-bugbounty-wordlist.txt \
     -mc all -fc 404 -ac \
     -t 50 -rate 100 \
     -o ffuf.json -of json

# 2. Extract discovered URLs from ffuf's JSON
jq -r '.results[].url' ffuf.json | sort -u > discovered-urls.txt

# 3. Content-verify with the main scanner (see Part 2)
./bb-content-verify.sh discovered-urls.txt verified.txt
```

### Extra ffuf tips

Recursion into discovered directories:

```bash
ffuf -u https://target.com/FUZZ -w ultimate-bugbounty-wordlist.txt \
     -mc 200,301,302,401,403 -recursion -recursion-depth 2 -t 50 -rate 100
```

Through Burp for inspection:

```bash
ffuf -u https://target.com/FUZZ -w cve-bugbounty-discovery.txt \
     -replay-proxy http://127.0.0.1:8080 -mc 200,401,403 -t 20 -rate 50
```

With authentication:

```bash
ffuf -u https://target.com/FUZZ -w ultimate-bugbounty-wordlist.txt \
     -H "Authorization: Bearer TOKEN" \
     -H "Cookie: session=VALUE" \
     -mc 200,401,403 -t 50 -rate 100
```

---

## Part 2 — Scanner Usage & Verification

### bb-content-verify.sh — the main scanner

This is the workhorse. It probes every URL with `httpx`, pulls a 1500-byte body preview, and runs **43 endpoint-specific validators**. Each validator requires **both** a path match **and** a body-content match, so a `/actuator/env` that returns an HTML "page not found" is rejected rather than reported.

```bash
# Interactive — prompts for input file and output filename
./bb-content-verify.sh

# With arguments: input file, output file
./bb-content-verify.sh discovered-urls.txt verified.txt

# Piped from ffuf
jq -r '.results[].url' ffuf.json | ./bb-content-verify.sh - verified.txt

# Help
./bb-content-verify.sh -h
```

Tunable via environment variables:

```bash
THREADS=100 RATE=200 TIMEOUT=15 FP_THRESH=5 \
  ./bb-content-verify.sh urls.txt out.txt

# Through a proxy, with auth
PROXY=http://127.0.0.1:8080 \
HEADER='Authorization: Bearer TOKEN' \
COOKIE='session=abc123' \
  ./bb-content-verify.sh urls.txt out.txt
```

| Variable | Default | Meaning |
|---|---|---|
| `THREADS` | 50 | httpx concurrency |
| `RATE` | 150 | requests per second |
| `TIMEOUT` | 10 | per-request timeout (s) |
| `FP_THRESH` | 8 | content-length seen ≥ this many times is treated as a soft-404/WAF template and filtered |
| `PROXY` | — | proxy URL |
| `HEADER` | — | one custom header |
| `COOKIE` | — | cookie string |

**Outputs three files** (based on your output name, e.g. `verified.txt`):

- `verified.txt` — severity-grouped report (`SEVERITY:TYPE | STATUS | CL | CONTENT-TYPE | URL`)
- `verified-urls.txt` — URLs only, for chaining into nuclei/Burp
- `verified.json` — full JSON records

### How the content validation works

The scanner rejects a response unless its body matches the format that endpoint should return. Examples:

| Endpoint | Required in body to count as a finding |
|---|---|
| Swagger/OpenAPI spec | `"swagger"`/`"openapi"` + `"paths"` keys |
| Swagger UI | `SwaggerUIBundle` JS marker |
| GraphQL | `"data"`/`"errors"`/`__schema` structure |
| Spring `/actuator/env` | `"activeProfiles"` / `"propertySources"` |
| Spring `/actuator/health` | `"status":"UP\|DOWN"` + `"components"` |
| Prometheus `/metrics` | `# HELP` / `# TYPE` lines |
| `.env` | `KEY=VALUE` with known prefixes (`DB_`, `AWS_`, …) |
| `.git/HEAD` | `ref: refs/heads/` |
| phpinfo | `PHP Version` + config table |
| Private keys | `-----BEGIN … PRIVATE KEY-----` |
| AWS keys | `AKIA[A-Z0-9]{16}` |
| Signup forms | `type="password"` + registration text |
| Admin consoles | known product title OR admin-UI structure |
| Kubernetes API/secrets | `"apiVersion"` + `"kind":"…List"` / `"kind":"Secret"` |
| Consul/Vault/Docker/RabbitMQ | product-specific JSON keys |

A dedicated `is_soft_404` check runs first and discards responses whose body is a JSON `{"error":"not found"}`, a login-redirect meta refresh, or a "page you requested does not exist" message — even when the status is `200`.

### Severity classification

```
CRITICAL  private keys, AWS keys, credential leaks, exposed setup wizards
HIGH      .env, .git, phpinfo, actuator env/beans, Prometheus metrics,
          directory listings, signup pages, admin consoles, stack traces,
          Kubernetes secrets, SQL dumps
MEDIUM    Swagger/OpenAPI, GraphQL, actuator health/index/mappings,
          Elasticsearch, server-status, debug mode, login pages,
          Consul/Vault/Docker/K8s API, Jenkins, RabbitMQ, HAProxy,
          nginx status, WSDL
LOW       source maps, webpack manifests, generic JSON/YAML/XML API responses
```

### bb-signup-verify.sh — signup/admin validator

Specialized for the `signup-wordlist.txt` results. Uses a 1500-byte body preview and looks for real HTML form elements (`type="password"`, `name="email"`, register/create-account text) rather than keywords alone.

```bash
./bb-signup-verify.sh                          # interactive
./bb-signup-verify.sh signup-hits.txt out.txt  # with args
THREADS=100 RATE=200 ./bb-signup-verify.sh signup-hits.txt out.txt
```

Classifies into `CRITICAL:SETUP_*`, `HIGH:SIGNUP_PAGE` / `ADMIN_CONSOLE`, `MEDIUM:LOGIN_PAGE` / `API_INTERFACE`, and `LOW:AUTH_PROTECTED` / `REDIRECT`.

### bb-smart-probe.sh — quick high-value probe

Single-pass detector for Swagger/actuator/metrics/GraphQL plus response-format analysis. Good for a fast first look before the full content-verify run.

```bash
./bb-smart-probe.sh urls.txt
./bb-smart-probe.sh urls.txt findings.txt
cat urls.txt | ./bb-smart-probe.sh - results.txt
```

### One-liners

`bb-oneliner.sh` takes input/output arguments; `oneliner.sh` is the bare copy-paste block. Both produce the same content-validated output as the main scanner.

```bash
./bb-oneliner.sh urls.txt true-positives.txt
```

---

## Part 3 — Verifying the Scripts Work

### Quick smoke test

Confirm the tools are installed and the scripts parse:

```bash
# Dependencies present?
command -v ffuf httpx jq >/dev/null && echo "deps OK" || echo "missing deps"

# Scripts syntactically valid? (bash -n parses without executing)
for s in bb-content-verify bb-signup-verify bb-smart-probe bb-oneliner; do
  bash -n "./$s.sh" && echo "$s.sh: syntax OK"
done

# Help text renders
./bb-content-verify.sh -h
```

### End-to-end test against a known-good target

`httpbin.org` returns predictable content and is safe to test against:

```bash
cat > test-urls.txt <<'EOF'
https://httpbin.org/json
https://httpbin.org/xml
https://httpbin.org/status/200
https://httpbin.org/status/404
https://httpbin.org/headers
EOF

./bb-content-verify.sh test-urls.txt test-out.txt
cat test-out.txt
```

You should see `/json` classified as a `LOW:JSON_API_CONFIRMED`, `/xml` as `LOW:XML_RESPONSE_CONFIRMED`, and the `404` correctly rejected — confirming the content validation and soft-404 rejection are both working.

### Confirming false-positive rejection

The scanner's whole value is that it rejects `200 OK` responses whose body is wrong for the path. In practice you'll see this in the summary box:

```
Probed:              413441
FP lengths removed:  17
Content-verified:    26
```

A large "Probed" number collapsing to a small "Content-verified" number is the design working — those hundreds of thousands of `200`s had bodies that didn't match any expected format, so they were discarded instead of flooding your report.

### If you hit the `[[: 0: syntax error` bug

Older copies of `bb-content-verify.sh` used `[[ "$VAR" -gt 0 ]]` on counts that `grep -c` returned with a trailing newline. The current version uses arithmetic evaluation `(( VAR > 0 ))` with sanitized counts. If you're running an old copy, patch it in place:

```bash
sed -i 's/\[\[ "$CRIT" -gt 0 \]\]/(( CRIT > 0 ))/g;
        s/\[\[ "$HIGH" -gt 0 \]\]/(( HIGH > 0 ))/g;
        s/\[\[ "$MED" -gt 0 \]\]/(( MED > 0 ))/g;
        s/\[\[ "$LOW" -gt 0 \]\]/(( LOW > 0 ))/g;
        s/\[\[ "$FP_CT" -gt 0 \]\]/(( FP_CT > 0 ))/g' ./bb-content-verify.sh
```

### Fixing CRLF line endings

If you edited a script on Windows and get `bad interpreter` or `\r` errors:

```bash
sed -i 's/\r$//' ./bb-content-verify.sh
# or
dos2unix ./bb-content-verify.sh
```

---

## Part 4 — Wordlist Coverage

### CVE paths (2019–2026)

ProxyLogon/ProxyShell, Log4Shell, MOVEit (CVE-2023-34362), Ivanti Connect Secure (CVE-2023-46805, CVE-2024-21887, CVE-2025-0282), Confluence RCE (CVE-2022-26134, CVE-2023-22515/22518, CVE-2024-21683), Citrix ADC / CitrixBleed (CVE-2019-19781, CVE-2023-4966), F5 BIG-IP (CVE-2020-5902, CVE-2022-1388), vCenter (CVE-2021-21972, CVE-2024-38812), PAN-OS GlobalProtect (CVE-2024-3400, CVE-2024-0012), Spring4Shell (CVE-2022-22965), FortiOS/FortiGate (CVE-2022-42475, CVE-2023-27997, CVE-2024-21762, CVE-2024-55591), TeamCity (CVE-2023-42793, CVE-2024-27198), Cisco IOS XE (CVE-2023-20198), WebLogic (CVE-2017-10271, CVE-2020-14882), Metabase (CVE-2023-38646), PHP-CGI (CVE-2024-4577), CUPS (CVE-2024-47176), Jenkins (CVE-2024-23897), ConnectWise (CVE-2024-1709), Veeam (CVE-2024-40711), Cleo (CVE-2024-50623), ManageEngine (CVE-2022-47966).

### Attack-surface coverage

SSRF surfaces (fetch/proxy/screenshot/webhook/pdf-render/oembed), file-upload endpoints, password-reset / OTP / 2FA / email-verification bypass surfaces, IDOR patterns (numeric IDs 1–200, UUIDs, `me`/`self`/`current`), hidden API versions (`v0`, `v1-beta`, `v1-internal`, `v1-legacy`), path-normalization bypass (`.;/`, `..;/`, `%2f`, `%252f`, `%00`), date-stamped backups (2020–2026), and framework configs (Next.js, Nuxt, Angular, Terraform, Helm, Ansible, Kubernetes manifests).

### Signup wordlist platforms

Jira (`Signup.jspa`, `SetupAdminAccount`), Confluence (`setupadministrator.action`), JSM/Service Desk customer portals, Keycloak (25 realms × registration/OIDC paths), OAuth/SSO/SAML, WordPress + 15 registration plugins, Drupal/Joomla/Magento, Laravel/Django/Rails/Node/Supabase/Firebase/Auth0, Jenkins/GitLab/Gitea/Bitbucket/TeamCity, Grafana/Kibana/Sentry, Zendesk/Freshdesk/ServiceNow, Discourse/phpBB/XenForo, Metabase/Superset/Strapi/Directus/Ghost/Hasura/n8n, and setup/install first-run wizards — across 40+ ports (80, 443, 3000, 5601, 8080, 8443, 9000, 9090, 8200, 8500, 15672, and more).

---

## Quick Reference

```bash
# Fuzz → extract → verify
ffuf -u https://target.com/FUZZ -w ultimate-bugbounty-wordlist.txt \
     -mc all -fc 404 -ac -t 50 -rate 100 -o ffuf.json -of json
jq -r '.results[].url' ffuf.json | sort -u > urls.txt
./bb-content-verify.sh urls.txt verified.txt

# Signup/admin hunt
ffuf -u https://target.comFUZZ -w signup-wordlist.txt \
     -mc 200,301,302,401,403 -t 50 -rate 100 -o signup.json -of json
jq -r '.results[].url' signup.json | ./bb-signup-verify.sh - signup-verified.txt

# Chain verified URLs into nuclei
nuclei -l verified-urls.txt -t ~/nuclei-templates/
```
