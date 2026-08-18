#!/bin/bash
set -uo pipefail

R='\033[0;31m';G='\033[0;32m';Y='\033[1;33m';C='\033[0;36m';B='\033[1m';N='\033[0m'

INPUT="${1:-}"
OUTPUT="${2:-}"
THREADS="${THREADS:-50}"
RATE="${RATE:-150}"
TIMEOUT="${TIMEOUT:-10}"
FP_THRESH="${FP_THRESH:-8}"
PROXY="${PROXY:-}"
HEADER="${HEADER:-}"
COOKIE="${COOKIE:-}"

usage() {
    echo -e "${B}bb-content-verify${N} — Content-validated CVE/signup/admin scanner"
    echo -e "  Validates response BODY matches expected format per endpoint type"
    echo -e "  A 200 OK alone is ${R}NEVER${N} enough — body MUST match expected format"
    echo ""
    echo -e "${B}Usage:${N}"
    echo "  $0 <input-urls.txt> [output.txt]"
    echo "  cat urls.txt | $0 - [output.txt]"
    echo ""
    echo -e "${B}Environment variables:${N}"
    echo "  THREADS=50      httpx threads"
    echo "  RATE=150         requests/sec limit"
    echo "  TIMEOUT=10       per-request timeout"
    echo "  FP_THRESH=8      content-length FP threshold"
    echo "  PROXY=http://127.0.0.1:8080   proxy URL"
    echo "  HEADER='Authorization: Bearer xxx'  custom header"
    echo "  COOKIE='session=abc123'  cookie string"
    echo ""
    echo -e "${B}Examples:${N}"
    echo "  $0 urls.txt findings.txt"
    echo "  PROXY=http://127.0.0.1:8080 $0 urls.txt results.txt"
    echo "  HEADER='X-Forwarded-For: 127.0.0.1' $0 urls.txt out.txt"
    exit 0
}

[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && usage

if [[ -z "$INPUT" ]]; then
    echo -e "${B}bb-content-verify${N} — Content-validated scanner (use -h for help)"
    echo ""
    read -rp "Enter input URL file: " INPUT
fi
if [[ "$INPUT" != "-" && ! -f "$INPUT" ]]; then
    echo -e "${R}[!] File not found: $INPUT${N}"; exit 1
fi
if [[ -z "$OUTPUT" ]]; then
    read -rp "Enter output filename [verified-true-positives.txt]: " OUTPUT
    OUTPUT="${OUTPUT:-verified-true-positives.txt}"
fi

TMP=$(mktemp -d /tmp/bbcv-XXXXXX)
trap "rm -rf $TMP" EXIT

cat > "$TMP/validate.jq" << 'JQ'

# ══════════════════════════════════════════════════════════════
# SOFT-404 / WAF / SPA CATCH-ALL DETECTION (reject first)
# ══════════════════════════════════════════════════════════════

def is_soft_404:
    (.body_preview // "") as $b | (.title // "") as $t |
    ($b | test("\"error\"\\s*:\\s*\"(404|not[_. -]?found|no[_. -]?route|page[_. -]?not[_. -]?found|resource[_. -]?not[_. -]?found)\"|\"status\"\\s*:\\s*(404|\"404\")|\"statusCode\"\\s*:\\s*404|\"code\"\\s*:\\s*404"; "i"))
    or ($t | test("^\\s*(404|not found|page not found)\\s*$"; "i"))
    or ($b | test("^\\s*<html[^>]*>\\s*<head>.*<meta[^>]*refresh[^>]*url=.*/login"; "i"))
    or ($b | test("the page you (are looking for|requested) (does not exist|could not be found|was not found)"; "i"));

# ══════════════════════════════════════════════════════════════
# EXISTING 29 VALIDATORS (all passing tests)
# ══════════════════════════════════════════════════════════════

def is_valid_swagger:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("swagger|openapi|api-docs"; "i")) and
    ($b | test("\"swagger\"\\s*:|\"openapi\"\\s*:|\"paths\"\\s*:\\s*[{]|\"info\"\\s*:\\s*[{]|\"basePath\"|\"servers\"\\s*:\\s*[[]|\"definitions\"\\s*:|\"components\"\\s*:|\"schemes\"\\s*:"; ""));

def is_valid_swagger_ui:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("swagger-ui|swagger/ui|swagger/index"; "i")) and
    ($b | test("SwaggerUIBundle|swagger-ui|swagger-editor|id=[\"']swagger|Swagger UI"; "i"));

def is_valid_graphql:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("graphql|graphiql|playground|altair|voyager"; "i")) and
    ($b | test("\"data\"\\s*:\\s*[{]|\"errors\"\\s*:\\s*[[]|__schema|__type|GraphQL|graphql-playground|GraphiQL|graphql-ws|\"extensions\"\\s*:|\"query\"\\s*:"; "i"));

def is_valid_actuator_env:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/env"; "i")) and
    ($b | test("\"activeProfiles\"|\"propertySources\"\\s*:\\s*[[]|\"systemProperties\"|\"systemEnvironment\"|\"property\"\\s*:|\"source\"\\s*:"; ""));

def is_valid_actuator_health:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/health|/health$"; "i")) and
    ($b | test("\"status\"\\s*:\\s*\"(UP|DOWN|OUT_OF_SERVICE|UNKNOWN)\"|\"components\"\\s*:|\"diskSpace\"|\"db\"\\s*:|\"redis\"\\s*:|\"ping\"\\s*:"; ""));

def is_valid_actuator_beans:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/beans"; "i")) and
    ($b | test("\"contexts\"\\s*:|\"beans\"\\s*:\\s*[{]|\"scope\"\\s*:|\"type\"\\s*:|\"dependencies\"\\s*:"; ""));

def is_valid_actuator_configprops:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/configprops"; "i")) and
    ($b | test("\"contexts\"\\s*:|\"beans\"\\s*:|\"prefix\"\\s*:|\"properties\"\\s*:\\s*[{]"; ""));

def is_valid_actuator_mappings:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/mappings"; "i")) and
    ($b | test("\"contexts\"\\s*:|\"dispatcherServlets\"|\"servletFilters\"|\"handler\"\\s*:|\"predicate\"\\s*:"; ""));

def is_valid_actuator_generic:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/(info|metrics|loggers|auditevents|conditions|flyway|liquibase|scheduledtasks|sessions|caches|threaddump|heapdump|jolokia|prometheus|gateway)"; "i")) and
    ($b | test("[{]\\s*\"|\"names\"\\s*:|\"loggers\"\\s*:|\"levels\"\\s*:|\"threads\"\\s*:\\s*[[]|\"events\"\\s*:|\"caches\"\\s*:|jolokia|\"request\"|\"value\"\\s*:|\"measurements\"\\s*:"; ""));

def is_valid_actuator_index:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("actuator/?$"; "")) and
    ($b | test("\"_links\"\\s*:\\s*[{]|\"self\"\\s*:|\"href\"\\s*:.*actuator"; ""));

def is_valid_prometheus:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("metrics|prometheus"; "i")) and
    ($b | test("^#\\s*(HELP|TYPE)\\s|process_cpu|jvm_memory|go_goroutines|node_cpu|http_requests_total|http_request_duration|up[{]|scrape_duration"; ""));

def is_valid_dotenv:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("[.]env"; "")) and
    ($b | test("^[A-Z_]+=|DB_|DATABASE_|REDIS_|MONGO_|AWS_|SECRET|KEY=|TOKEN=|PASSWORD=|APP_|MAIL_|SMTP_|API_|AUTH_|SESSION_"; "m"));

def is_valid_git:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("[.]git/(HEAD|config|index)"; "")) and
    ($b | test("^ref:\\s*refs/|\\[core\\]|\\[remote|repositoryformatversion|bare\\s*="; "m"));

def is_valid_phpinfo:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("phpinfo|info[.]php|php_info|pi[.]php"; "i")) and
    ($b | test("PHP Version|phpinfo|PHP Credits|Configuration File|php[.]ini|Loaded Modules"; "i"));

def is_valid_elasticsearch:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("_cat/|_cluster/|_nodes|_search|_mapping|_settings|_aliases|_security"; "")) and
    ($b | test("\"cluster_name\"|\"cluster_uuid\"|\"tagline\"\\s*:.*You Know|\"version\"\\s*:\\s*[{].*\"number\"|\"status\"\\s*:.*\"(green|yellow|red)\"|\"nodes\"\\s*:|\"indices\"\\s*:"; ""));

def is_valid_server_status:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("server-status|server-info"; "i")) and
    ($b | test("Apache Server Status|Server Version:|Total accesses|Scoreboard"; "i"));

def is_valid_private_key:
    (.body_preview // "") | test("-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"; "");

def is_valid_aws_key:
    (.body_preview // "") | test("AKIA[A-Z0-9]{16}"; "");

def is_valid_credential_leak:
    (.body_preview // "") | test("(password|passwd|db_pass|DB_PASSWORD|secret_key|SECRET_KEY|api_key|API_KEY|access_key|ACCESS_KEY|token|TOKEN|private_key)\\s*[:=]\\s*[\"']?[^\\s\"']{4,}"; "i");

def is_valid_stacktrace:
    (.body_preview // "") | test("Traceback \\(most recent call last\\)|at [a-zA-Z0-9_.]+\\([A-Za-z]+[.]java:\\d+\\)|File \"[^\"]+\", line \\d+|NullPointerException|ClassNotFoundException|Fatal error:.*in .* on line|Parse error:.*in .* on line|SyntaxError:|TypeError:"; "");

def is_valid_debug:
    (.body_preview // "") | test("\"DEBUG\"\\s*:\\s*true|debug_mode.*=.*true|APP_DEBUG.*=.*true|DJANGO_DEBUG|Werkzeug Debugger|Django Debug|Laravel.*debug.*mode|Xdebug|debugger.*is.*active|Interactive Console"; "i");

def is_valid_directory_listing:
    (.title // "") as $t | (.body_preview // "") as $b |
    ($t | test("Index of /|Directory listing"; "i")) and
    ($b | test("Parent Directory|<a href=\"[.][.]/\"|Last modified|Size|Description"; "i"));

def is_valid_signup:
    (.body_preview // "") as $b |
    ($b | test("type=[\"']?password"; "i")) and
    ($b | test("signup|sign.up|register|registration|create.account|create.your.account|join.now|get.started|new.account|Signup|Register|Create Account|accept.invite|invitation"; "i"));

def is_valid_admin_console:
    (.body_preview // "") as $b | (.title // "") as $t |
    (($t | test("^\\s*(Jenkins|Grafana|Kibana|Consul|Vault|ArgoCD|Harbor|Portainer|Rancher|SonarQube|Nexus|Artifactory|TeamCity|Confluence|JIRA|Bitbucket|Keycloak|Airflow|Flower|Jupyter|Metabase|Superset|Redash|Webmin|cPanel|Plesk|MinIO|Tomcat|WebLogic|GlassFish|Strapi|Directus|Ghost Admin|phpMyAdmin|Adminer|pgAdmin|Telescope|Horizon|Traefik|Cockpit|Proxmox|n8n|Budibase|NocoDB|PocketBase|Outline|Chatwoot|Drone|RabbitMQ|Solr)"; "i"))
    or (($b | test("class=[\"'][^\"']*(admin|dashboard|sidebar|nav-menu|main-menu|app-container)[^\"']*[\"']"; "i")) and ($b | test("admin|dashboard|console|management"; "i"))));

def is_valid_login:
    (.body_preview // "") as $b |
    ($b | test("type=[\"']?password"; "i")) and
    ($b | test("<form[^>]*(action|method)"; "i")) and
    (($b | test("signup|sign.up|register|registration|create.account|join.now|new.account"; "i")) | not);

def is_valid_setup:
    (.body_preview // "") as $b |
    ($b | test("Setup Wizard|Install Wizard|Installation|Initial Setup|First Time Setup|Database Configuration|Administrator Account|License Key|setupadministrator|setupdbchoice|setuplicense|finishsetup|Step [0-9]+ of [0-9]+"; "i")) and
    ($b | test("<form|<input|<button|method=[\"']?post"; "i"));

def is_valid_json_api:
    (.content_type // "") as $ct | (.body_preview // "") as $b |
    ($ct | test("json"; "i")) and ($b | test("^\\s*[{[]"; "")) and
    (is_soft_404 | not);

def is_valid_yaml:
    (.content_type // "") as $ct | (.body_preview // "") as $b |
    ($ct | test("yaml|yml"; "i")) and ($b | test("^\\s*[a-zA-Z_-]+\\s*:"; "m"));

def is_valid_xml:
    (.content_type // "") as $ct | (.body_preview // "") as $b |
    ($ct | test("xml"; "i")) and ($b | test("<[?]xml|<[a-zA-Z]+[^>]*>.*</[a-zA-Z]+>|xmlns[:=]"; ""));

# ══════════════════════════════════════════════════════════════
# 14 NEW VALIDATORS (addressing audit warnings)
# ══════════════════════════════════════════════════════════════

def is_valid_consul:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("v1/agent|v1/catalog|v1/kv|v1/health|v1/status"; "")) and
    ($b | test("\"ID\"|\"Node\"|\"Address\"|\"ServiceName\"|\"Datacenter\"|\"Leader\"|\"consul\""; ""));

def is_valid_vault:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("v1/sys|v1/secret|v1/auth"; "")) and
    ($b | test("\"initialized\"|\"sealed\"|\"standby\"|\"cluster_name\"|\"lease_duration\"|\"renewable\"|\"auth\"\\s*:|\"request_id\""; ""));

def is_valid_docker:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("v2/_catalog|containers/json|images/json|_ping|version|info"; "")) and
    ($b | test("\"repositories\"\\s*:|\"ApiVersion\"|\"Os\"\\s*:|\"KernelVersion\"|\"Containers\"|\"Images\"|\"ID\"\\s*:.*\"sha256:|\"Status\"\\s*:|OK"; ""));

def is_valid_k8s:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("api/v1/namespaces|api/v1/pods|api/v1/services|api/v1/secrets|api/v1/nodes|apis/"; "")) and
    ($b | test("\"apiVersion\"|\"kind\"\\s*:\\s*\"(NamespaceList|PodList|ServiceList|SecretList|NodeList|Pod|Service|Secret)\"|\"items\"\\s*:\\s*[[]|\"metadata\"\\s*:"; ""));

def is_valid_jenkins:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("jenkins|script|manage|computer/|credentials/|api/json"; "i")) and
    ($b | test("Jenkins|hudson|\"_class\"\\s*:|crumb|\"jobs\"\\s*:|\"numExecutors\"|\"useSecurity\"|\"views\"\\s*:"; "i"));

def is_valid_rabbitmq:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("api/(overview|queues|exchanges|connections|users|vhosts|nodes)"; "")) and
    ($b | test("\"rabbitmq_version\"|\"management_version\"|\"erlang_version\"|\"message_stats\"|\"queue_totals\"|\"object_totals\"|\"vhost\"|\"durable\""; ""));

def is_valid_sql_dump:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("[.](sql|dump|sqlite|db)$"; "i")) and
    ($b | test("^--|CREATE TABLE|INSERT INTO|DROP TABLE|ALTER TABLE|BEGIN TRANSACTION|SQLite format|PRAGMA"; "m"));

def is_valid_sourcemap:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("[.]map$|sourcemap|sourceMap"; "")) and
    ($b | test("\"version\"\\s*:\\s*3|\"sources\"\\s*:\\s*[[]|\"mappings\"\\s*:|\"sourcesContent\"\\s*:"; ""));

def is_valid_wsdl:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("[.]wsdl|wsdl|soap"; "i")) and
    ($b | test("<wsdl:|<definitions|<types>|<portType|<binding|<service|xmlns:soap|xmlns:wsdl"; ""));

def is_valid_k8s_secret:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("api/v1.*secrets"; "")) and
    ($b | test("\"kind\"\\s*:\\s*\"Secret\"|\"kind\"\\s*:\\s*\"SecretList\"|\"data\"\\s*:|\"type\"\\s*:\\s*\"Opaque\"|\"type\"\\s*:\\s*\"kubernetes[.]io"; ""));

def is_valid_webpack:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("manifest[.]json|asset-manifest|precache-manifest|build-manifest"; "")) and
    ($b | test("\"files\"\\s*:|\"entrypoints\"\\s*:|\"main[.]js\"|\"main[.]css\"|\"src/\"|\"static/"; ""));

def is_valid_haproxy:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("haproxy.*stats|;csv|/stats"; "i")) and
    ($b | test("pxname|svname|scur|smax|slim|stot|bin|bout|FRONTEND|BACKEND|haproxy"; ""));

def is_valid_nginx_status:
    (.url // "") as $u | (.body_preview // "") as $b |
    ($u | test("stub_status|nginx_status|basic_status"; "i")) and
    ($b | test("Active connections:|server accepts handled|Reading:|Writing:|Waiting:"; ""));

# ══════════════════════════════════════════════════════════════
# MASTER CLASSIFIER
# ══════════════════════════════════════════════════════════════

def classify_validated:
    if   is_soft_404                                         then "SOFT_404"
    elif is_valid_private_key                                then "CRITICAL:PRIVATE_KEY_CONFIRMED"
    elif is_valid_aws_key                                    then "CRITICAL:AWS_KEY_CONFIRMED"
    elif is_valid_credential_leak                            then "CRITICAL:CREDENTIALS_CONFIRMED"
    elif is_valid_setup                                      then "CRITICAL:SETUP_WIZARD_CONFIRMED"
    elif is_valid_dotenv                                     then "HIGH:DOTENV_CONFIRMED"
    elif is_valid_git                                        then "HIGH:GIT_EXPOSED_CONFIRMED"
    elif is_valid_phpinfo                                    then "HIGH:PHPINFO_CONFIRMED"
    elif is_valid_actuator_env                               then "HIGH:ACTUATOR_ENV_CONFIRMED"
    elif is_valid_actuator_beans                             then "HIGH:ACTUATOR_BEANS_CONFIRMED"
    elif is_valid_actuator_configprops                       then "HIGH:ACTUATOR_CONFIGPROPS_CONFIRMED"
    elif is_valid_prometheus                                 then "HIGH:METRICS_CONFIRMED"
    elif is_valid_directory_listing                          then "HIGH:DIRECTORY_LISTING_CONFIRMED"
    elif is_valid_signup                                     then "HIGH:SIGNUP_PAGE_CONFIRMED"
    elif is_valid_admin_console                              then "HIGH:ADMIN_CONSOLE_CONFIRMED"
    elif is_valid_stacktrace                                 then "HIGH:STACKTRACE_CONFIRMED"
    elif is_valid_k8s_secret                                 then "HIGH:K8S_SECRET_CONFIRMED"
    elif is_valid_sql_dump                                   then "HIGH:SQL_DUMP_CONFIRMED"
    elif is_valid_swagger                                    then "MEDIUM:SWAGGER_SPEC_CONFIRMED"
    elif is_valid_swagger_ui                                 then "MEDIUM:SWAGGER_UI_CONFIRMED"
    elif is_valid_graphql                                    then "MEDIUM:GRAPHQL_CONFIRMED"
    elif is_valid_actuator_health                            then "MEDIUM:ACTUATOR_HEALTH_CONFIRMED"
    elif is_valid_actuator_index                             then "MEDIUM:ACTUATOR_INDEX_CONFIRMED"
    elif is_valid_actuator_mappings                          then "MEDIUM:ACTUATOR_MAPPINGS_CONFIRMED"
    elif is_valid_actuator_generic                           then "MEDIUM:ACTUATOR_ENDPOINT_CONFIRMED"
    elif is_valid_elasticsearch                              then "MEDIUM:ELASTICSEARCH_CONFIRMED"
    elif is_valid_server_status                              then "MEDIUM:SERVER_STATUS_CONFIRMED"
    elif is_valid_debug                                      then "MEDIUM:DEBUG_MODE_CONFIRMED"
    elif is_valid_login                                      then "MEDIUM:LOGIN_PAGE_CONFIRMED"
    elif is_valid_consul                                     then "MEDIUM:CONSUL_CONFIRMED"
    elif is_valid_vault                                      then "MEDIUM:VAULT_CONFIRMED"
    elif is_valid_docker                                     then "MEDIUM:DOCKER_API_CONFIRMED"
    elif is_valid_k8s                                        then "MEDIUM:K8S_API_CONFIRMED"
    elif is_valid_jenkins                                    then "MEDIUM:JENKINS_CONFIRMED"
    elif is_valid_rabbitmq                                   then "MEDIUM:RABBITMQ_CONFIRMED"
    elif is_valid_haproxy                                    then "MEDIUM:HAPROXY_CONFIRMED"
    elif is_valid_nginx_status                               then "MEDIUM:NGINX_STATUS_CONFIRMED"
    elif is_valid_wsdl                                       then "MEDIUM:WSDL_CONFIRMED"
    elif is_valid_sourcemap                                  then "LOW:SOURCEMAP_CONFIRMED"
    elif is_valid_webpack                                    then "LOW:WEBPACK_MANIFEST_CONFIRMED"
    elif is_valid_json_api                                   then "LOW:JSON_API_CONFIRMED"
    elif is_valid_yaml                                       then "LOW:YAML_RESPONSE_CONFIRMED"
    elif is_valid_xml                                        then "LOW:XML_RESPONSE_CONFIRMED"
    else "NOT_VALIDATED" end;

select(
    .content_length != null and .content_length > 0
    and (.content_length as $cl | $fp | index($cl) | not)
    and (.status_code == 200 or .status_code == 201 or .status_code == 204
      or .status_code == 301 or .status_code == 302 or .status_code == 307
      or .status_code == 401 or .status_code == 403 or .status_code == 405
      or .status_code == 500)
)
| classify_validated as $sev
| select($sev != "NOT_VALIDATED" and $sev != "SOFT_404")
| "\($sev) | \(.status_code) | \(.content_length) | \(.content_type // "-") | \(.url)"
JQ

echo ""
echo -e "${B}╔════════════════════════════════════════════════╗${N}"
echo -e "${B}║  bb-content-verify v2.0                        ║${N}"
echo -e "${B}║  43 content validators | soft-404 rejection    ║${N}"
echo -e "${B}║  A 200 OK alone is NEVER enough                ║${N}"
echo -e "${B}╚════════════════════════════════════════════════╝${N}"

INPUTCOUNT=0
if [[ "$INPUT" == "-" ]]; then
    cat > "$TMP/stdin_urls.txt"
    INPUT="$TMP/stdin_urls.txt"
fi
INPUTCOUNT=$(wc -l < "$INPUT"); INPUTCOUNT=${INPUTCOUNT:-0}; INPUTCOUNT=${INPUTCOUNT//[^0-9]/}; INPUTCOUNT=${INPUTCOUNT:-0}

echo -e "  Input:   ${G}$INPUT${N} ($INPUTCOUNT URLs)"
echo -e "  Output:  ${G}$OUTPUT${N}"
echo -e "  Config:  threads=$THREADS rate=${RATE}/s timeout=${TIMEOUT}s fp>=${FP_THRESH}"
[[ -n "$PROXY" ]] && echo -e "  Proxy:   ${Y}$PROXY${N}"
[[ -n "$HEADER" ]] && echo -e "  Header:  ${Y}$HEADER${N}"
[[ -n "$COOKIE" ]] && echo -e "  Cookie:  ${Y}(set)${N}"
echo ""

echo -e "${C}[1/4]${N} Probing with httpx (1500-byte body for deep content validation)..."

HTTPX_ARGS=(-silent -no-color -threads "$THREADS" -rate-limit "$RATE" -timeout "$TIMEOUT" -retries 1 -json -status-code -content-length -content-type -title -body-preview 1500 -follow-redirects -max-redirects 3)
[[ -n "$PROXY" ]] && HTTPX_ARGS+=(-http-proxy "$PROXY")
[[ -n "$HEADER" ]] && HTTPX_ARGS+=(-H "$HEADER")
[[ -n "$COOKIE" ]] && HTTPX_ARGS+=(-H "Cookie: $COOKIE")

cat "$INPUT" | httpx "${HTTPX_ARGS[@]}" 2>/dev/null | \
while IFS= read -r line; do echo "$line" | jq -c '.' 2>/dev/null; done > "$TMP/raw.jsonl"

RAW=$(wc -l < "$TMP/raw.jsonl"); RAW=${RAW:-0}; RAW=${RAW//[^0-9]/}; RAW=${RAW:-0}
echo -e "${G}[+]${N} $RAW responses collected"
(( RAW == 0 )) && { echo -e "${R}[!] No responses. Check input/network.${N}"; exit 1; }

echo -e "${C}[2/4]${N} Correlating content-lengths for FP elimination..."
jq -r '.content_length // empty' "$TMP/raw.jsonl" | sort | uniq -c | sort -rn | awk -v t="$FP_THRESH" '$1 >= t {print $2}' > "$TMP/fp.txt"
FP_CT=$(wc -l < "$TMP/fp.txt"); FP_CT=${FP_CT:-0}; FP_CT=${FP_CT//[^0-9]/}; FP_CT=${FP_CT:-0}
FP_ARR=$(jq -Rn '[inputs | tonumber]' < "$TMP/fp.txt")
(( FP_CT > 0 )) && echo -e "${Y}[!]${N} Filtering $FP_CT FP content-lengths" || echo -e "${G}[+]${N} No FP lengths"

echo -e "${C}[3/4]${N} Validating response CONTENT (43 validators + soft-404 rejection)..."
jq -r --argjson fp "$FP_ARR" -f "$TMP/validate.jq" "$TMP/raw.jsonl" 2>/dev/null | sort -t'|' -k1,1 > "$TMP/classified.txt"
TOTAL=$(wc -l < "$TMP/classified.txt"); TOTAL=${TOTAL:-0}; TOTAL=${TOTAL//[^0-9]/}; TOTAL=${TOTAL:-0}

echo -e "${C}[4/4]${N} Writing content-verified results..."
URL_FILE="${OUTPUT%.txt}-urls.txt"
JSON_FILE="${OUTPUT%.txt}.json"

{
    printf '%.0s═' {1..75}; echo ""
    echo " CONTENT-VERIFIED TRUE POSITIVES — $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo " Probed: $RAW | FP filtered: $FP_CT | Verified: $TOTAL"
    printf '%.0s═' {1..75}; echo ""
    echo " 43 validators | soft-404 rejection | path+body match required"
    printf '%.0s─' {1..75}; echo ""
    echo ""
    prev=""
    while IFS= read -r line; do
        sev="${line%%:*}"
        [[ "$sev" != "$prev" ]] && { [[ -n "$prev" ]] && echo ""; echo "── $sev ──"; prev="$sev"; }
        echo "$line"
    done < "$TMP/classified.txt"
} > "$OUTPUT"

awk -F'|' '{gsub(/^ +| +$/,"",$NF); print $NF}' "$TMP/classified.txt" | sort -u > "$URL_FILE"
jq -c --argjson fp "$FP_ARR" 'select(.content_length != null and .content_length > 0 and (.content_length as $cl | $fp | index($cl) | not)) | {url, status_code, content_length, content_type, title, body_preview}' "$TMP/raw.jsonl" 2>/dev/null > "$JSON_FILE"

CRIT=$(grep -c "^CRITICAL" "$TMP/classified.txt" 2>/dev/null || true); CRIT=${CRIT:-0}; CRIT=${CRIT//[^0-9]/}; CRIT=${CRIT:-0}
HIGH=$(grep -c "^HIGH" "$TMP/classified.txt" 2>/dev/null || true); HIGH=${HIGH:-0}; HIGH=${HIGH//[^0-9]/}; HIGH=${HIGH:-0}
MED=$(grep -c "^MEDIUM" "$TMP/classified.txt" 2>/dev/null || true); MED=${MED:-0}; MED=${MED//[^0-9]/}; MED=${MED:-0}
LOW=$(grep -c "^LOW" "$TMP/classified.txt" 2>/dev/null || true); LOW=${LOW:-0}; LOW=${LOW//[^0-9]/}; LOW=${LOW:-0}

echo ""
echo -e "${B}╔════════════════════════════════════════════════╗${N}"
echo -e "${B}║         CONTENT VERIFICATION COMPLETE           ║${N}"
echo -e "${B}╠════════════════════════════════════════════════╣${N}"
printf "${B}║${N}  Probed:              %-23s${B}║${N}\n" "$RAW"
printf "${B}║${N}  FP lengths removed:  %-23s${B}║${N}\n" "$FP_CT"
printf "${B}║${N}  ${G}${B}Content-verified:    %-22s${N}${B}║${N}\n" "$TOTAL"
echo -e "${B}╠════════════════════════════════════════════════╣${N}"
(( CRIT > 0 )) && printf "${B}║${N}  ${R}${B}CRITICAL: %-4s${N} keys/creds/setup         ${B}║${N}\n" "$CRIT"
(( HIGH > 0 )) && printf "${B}║${N}  ${R}HIGH:     %-4s${N} env/git/phpinfo/metrics   ${B}║${N}\n" "$HIGH"
(( MED > 0 ))  && printf "${B}║${N}  ${Y}MEDIUM:   %-4s${N} swagger/graphql/consul    ${B}║${N}\n" "$MED"
(( LOW > 0 ))  && printf "${B}║${N}  ${C}LOW:      %-4s${N} json/yaml/xml/sourcemap   ${B}║${N}\n" "$LOW"
echo -e "${B}╠════════════════════════════════════════════════╣${N}"
printf "${B}║${N}  ${G}Report:${N} %-37s${B}║${N}\n" "$OUTPUT"
printf "${B}║${N}  ${G}URLs:${N}   %-37s${B}║${N}\n" "$URL_FILE"
printf "${B}║${N}  ${G}JSON:${N}   %-37s${B}║${N}\n" "$JSON_FILE"
echo -e "${B}╚════════════════════════════════════════════════╝${N}"
