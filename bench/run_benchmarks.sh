#!/usr/bin/env bash
set -euo pipefail

SUBCMD="${1:-all}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"

WORK_DIR="/tmp/perno_web_bench"
CERT_DIR="$WORK_DIR/certs"
BIN_DIR="$WORK_DIR/bin"
LOG_DIR="$WORK_DIR/logs"
REPORT="$REPO_DIR/bench/BENCHMARK_REPORT.md"

WARMUP_SECS="${WARMUP_SECS:-3}"
MEASURE_SECS="${MEASURE_SECS:-10}"
OPEN_LOOP_SECS="${OPEN_LOOP_SECS:-5}"
OPEN_LOOP_RATE="${OPEN_LOOP_RATE:-5000}"
WS_CONNS="${WS_CONNS:-32}"
WS_OL_CONNS="${WS_OL_CONNS:-16}"
INCLUDE_PYTHON="${INCLUDE_PYTHON:-1}"
SMOKE="${SMOKE:-0}"

if [ "$SUBCMD" = "smoke" ]; then
  SMOKE=1
fi

mkdir -p "$CERT_DIR" "$BIN_DIR" "$LOG_DIR"

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "$OS_NAME" = "Darwin" ]; then
  P_CORES="$(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  TOTAL_CPUS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  if [ "$P_CORES" -gt 4 ]; then
    MULTI_CORES=4
  else
    MULTI_CORES="$P_CORES"
  fi
  HW_MODEL="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Chip|Model Name/{print $2}' | paste -sd ', ' -)"
  RAM_BYTES="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
  RAM_DETAIL="$(( RAM_BYTES / 1073741824 )) GiB"
  OS_DETAIL="$(sw_vers -productName) $(sw_vers -productVersion) ($(uname -r))"
else
  TOTAL_CPUS="$(nproc 2>/dev/null || echo 4)"
  P_CORES="$TOTAL_CPUS"
  MULTI_CORES=$(( TOTAL_CPUS > 4 ? 4 : TOTAL_CPUS ))
  HW_MODEL="$(lscpu 2>/dev/null | awk -F': +' '/Model name/{print $2; exit}' || echo "$ARCH_NAME")"
  RAM_KB="$(awk '/MemTotal/{print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
  RAM_DETAIL="$(( RAM_KB / 1048576 )) GiB"
  OS_DETAIL="$(uname -sr)"
fi

# Resolve working Rust toolchain (Conda rust inside pixi bench env can collide with Mojo's libLLVM.dylib on macOS)
CARGO_BIN=""
RUSTC_BIN=""
if [ "$OS_NAME" = "Darwin" ] && [ -x "$HOME/.cargo/bin/rustc" ] && [ -x "$HOME/.cargo/bin/cargo" ]; then
  RUSTC_BIN="$HOME/.cargo/bin/rustc"
  CARGO_BIN="$HOME/.cargo/bin/cargo"
elif (rustc --version >/dev/null 2>&1) && (cargo --version >/dev/null 2>&1); then
  RUSTC_BIN="$(command -v rustc)"
  CARGO_BIN="$(command -v cargo)"
elif [ -x "$HOME/.cargo/bin/rustc" ] && [ -x "$HOME/.cargo/bin/cargo" ] && ("$HOME/.cargo/bin/rustc" --version >/dev/null 2>&1); then
  RUSTC_BIN="$HOME/.cargo/bin/rustc"
  CARGO_BIN="$HOME/.cargo/bin/cargo"
fi

MOJO_VER="$(mojo --version 2>/dev/null | head -n 1 || echo 'n/a')"
RUST_VER="$( ([ -n "$RUSTC_BIN" ] && "$RUSTC_BIN" --version 2>/dev/null) | head -n 1 || echo 'n/a')"
GO_VER="$(go version 2>/dev/null | head -n 1 || echo 'n/a')"
OSSL_VER="$(openssl version 2>/dev/null | head -n 1 || echo 'n/a')"
WRK_VER="$( (wrk --version 2>&1 || true) | head -n 1 )"
OHA_VER="$( (oha --version 2>&1 || true) | head -n 1 )"
H2LOAD_VER="$( (h2load --version 2>&1 || true) | head -n 1 )"
PY_VER="$(python --version 2>&1 | head -n 1 || echo 'n/a')"
FASTAPI_VER="$(python -c "import fastapi, granian; print(f'fastapi {fastapi.__version__}, granian {granian.__version__}')" 2>/dev/null || echo 'n/a')"

if [ "$FASTAPI_VER" = "n/a" ] || ! command -v granian >/dev/null 2>&1; then
  INCLUDE_PYTHON=0
fi

echo "=== Perno-Web Comparative Benchmark Suite ($SUBCMD) ==="
echo "Host: $HW_MODEL | $OS_DETAIL | P-cores=$P_CORES (multi=$MULTI_CORES, total_cpus=$TOTAL_CPUS)"
echo "Mojo: $MOJO_VER | Rust: $RUST_VER | Go: $GO_VER | Python: $PY_VER ($FASTAPI_VER)"
echo "Tools: wrk=[$WRK_VER] | oha=[$OHA_VER] | h2load=[$H2LOAD_VER] | OpenSSL=[$OSSL_VER]"

HAS_WRK=0
HAS_OHA=0
HAS_H2LOAD=0
command -v wrk >/dev/null 2>&1 && HAS_WRK=1
command -v oha >/dev/null 2>&1 && HAS_OHA=1
command -v h2load >/dev/null 2>&1 && HAS_H2LOAD=1

if [ "$SMOKE" != "1" ]; then
  if [ "$HAS_WRK" -eq 0 ] && [ "$HAS_OHA" -eq 0 ]; then
    echo "ERROR: neither 'wrk' nor 'oha' found on PATH. Install wrk or oha (on Linux x86_64 wrk is in pixi bench env)." >&2
    exit 1
  fi
  if [ "$HAS_H2LOAD" -eq 0 ]; then
    echo "WARN: 'h2load' not found on PATH; H2 TLS saturation RPS will be skipped." >&2
  fi
fi

# Taskset CPU pinning helper (Linux only)
srv_pin_prefix() {
  local cores="$1"
  if [ "$OS_NAME" = "Linux" ] && command -v taskset >/dev/null 2>&1 && [ "$TOTAL_CPUS" -ge 2 ]; then
    if [ "$cores" -eq 1 ]; then
      echo "taskset -c 0"
    else
      local srv_max=$(( cores - 1 ))
      if [ "$TOTAL_CPUS" -le "$cores" ]; then
        srv_max=$(( TOTAL_CPUS / 2 - 1 ))
        [ "$srv_max" -lt 0 ] && srv_max=0
      fi
      echo "taskset -c 0-${srv_max}"
    fi
  fi
}

gen_pin_prefix() {
  local cores="$1"
  if [ "$OS_NAME" = "Linux" ] && command -v taskset >/dev/null 2>&1 && [ "$TOTAL_CPUS" -ge 2 ]; then
    local gen_min=1
    if [ "$cores" -gt 1 ]; then
      if [ "$TOTAL_CPUS" -gt "$cores" ]; then
        gen_min="$cores"
      else
        gen_min=$(( TOTAL_CPUS / 2 ))
        [ "$gen_min" -lt 1 ] && gen_min=1
      fi
    fi
    local gen_max=$(( TOTAL_CPUS - 1 ))
    if [ "$gen_min" -le "$gen_max" ]; then
      echo "taskset -c ${gen_min}-${gen_max}"
    fi
  fi
}

generate_certs() {
  if [ -f "$CERT_DIR/leaf.crt" ] && [ -f "$CERT_DIR/leaf.key" ] && [ -f "$CERT_DIR/ca.crt" ]; then
    return
  fi
  cat > "$CERT_DIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Perno Web Bench CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
  cat > "$CERT_DIR/leaf.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = localhost
[v3_req]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/ca.key"
  openssl req -new -x509 -days 365 -key "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" -config "$CERT_DIR/ca.cnf" -sha256
  openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/leaf.key"
  openssl req -new -key "$CERT_DIR/leaf.key" -out "$CERT_DIR/leaf.csr" -config "$CERT_DIR/leaf.cnf" -sha256
  openssl x509 -req -in "$CERT_DIR/leaf.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -out "$CERT_DIR/leaf.crt" -days 365 -sha256 -extensions v3_req -extfile "$CERT_DIR/leaf.cnf"
  cat "$CERT_DIR/leaf.crt" "$CERT_DIR/ca.crt" > "$CERT_DIR/chain.crt"
}

HAS_MOJN_BENCH=0

build_all() {
  echo "--- Building release benchmark binaries ---"
  mojo build --Werror -O3 -I . bench/bench_perno_web.mojo -o "$BIN_DIR/bench_perno_web"
  mojo build --Werror -O3 -I . bench/bench_perno_http_baseline.mojo -o "$BIN_DIR/bench_perno_http_baseline"
  mojo build --Werror -O3 -I . bench/bench_ws_echo.mojo -o "$BIN_DIR/bench_ws_echo"

  # Build optional Mojn[T] W3 benchmark strictly inside isolated `-e mojn` env
  # (keeps default & `[feature.bench]` environments 100% `mojn`-free).
  if [ -f "$REPO_DIR/bench/bench_perno_web_mojn.mojo" ]; then
    local pixi_bin="${PIXI_EXE:-$(command -v pixi 2>/dev/null || true)}"
    if [ -n "$pixi_bin" ]; then
      if (
        PATH="${PATH#$REPO_DIR/.pixi/envs/bench/bin:}"
        PATH="${PATH#$REPO_DIR/.pixi/envs/default/bin:}"
        export PATH
        unset PIXI_PROJECT_MANIFEST PIXI_PROJECT_NAME PIXI_PROJECT_ROOT PIXI_PROJECT_VERSION \
              PIXI_WORKSPACE_MANIFEST PIXI_WORKSPACE_NAME PIXI_WORKSPACE_ROOT PIXI_WORKSPACE_VERSION \
              PIXI_ENVIRONMENT_NAME PIXI_ENVIRONMENT_PLATFORMS PIXI_IN_SHELL PIXI_PROMPT \
              CONDA_DEFAULT_ENV CONDA_PREFIX CONDA_SHLVL MODULAR_HOME
        "$pixi_bin" run -e mojn mojo build --Werror -O3 -I . -I perno_web_mojn \
          bench/bench_perno_web_mojn.mojo -o "$BIN_DIR/bench_perno_web_mojn"
      ); then
        HAS_MOJN_BENCH=1
      else
        echo "WARN: skipping optional perno-web-mojn W3 bench (failed to build in -e mojn)" >&2
      fi
    fi
  fi

  if [ -n "$CARGO_BIN" ] && [ -n "$RUSTC_BIN" ]; then
    (cd bench/rust && RUSTC="$RUSTC_BIN" "$CARGO_BIN" build --release --target-dir "$WORK_DIR/rust-target")
    cp "$WORK_DIR/rust-target/release/perno_web_bench_rust" "$BIN_DIR/perno_web_bench_rust"
  else
    echo "ERROR: No working rustc/cargo found (conda rust collided with libLLVM or missing)." >&2
    exit 1
  fi

  (cd bench/go && go build -o "$BIN_DIR/fiber_bench" ./cmd/fiber_bench && go build -o "$BIN_DIR/nethttp_bench" ./cmd/nethttp_bench)

  cat > "$WORK_DIR/w3_post.lua" <<'EOF'
wrk.method = "POST"
wrk.body   = '{"id":42,"name":"perno-web","active":true,"score":99.5}'
wrk.headers["Content-Type"] = "application/json"
EOF
}

SRV_PID=""
SRV_PORT=""

start_server() {
  local tag="$1"
  local cores="$2"
  shift 2
  local ready_file="$WORK_DIR/ready_${tag}.txt"
  rm -f "$ready_file"
  local pin
  pin="$(srv_pin_prefix "$cores")"
  $pin "$@" --cores "$cores" --ready-file "$ready_file" > "$LOG_DIR/srv_${tag}.log" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 1 160); do
    if [ -s "$ready_file" ]; then
      SRV_PORT="$(cat "$ready_file")"
      return 0
    fi
    if ! kill -0 "$SRV_PID" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done
  echo "ERROR: server $tag failed to start" >&2
  cat "$LOG_DIR/srv_${tag}.log" >&2 || true
  kill "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
  return 1
}

start_granian_server() {
  local tag="$1"
  local cores="$2"
  local mode="$3"
  local tls_flag="${4:-0}"
  local ready_port
  ready_port="$(python -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  local pin
  pin="$(srv_pin_prefix "$cores")"
  local extra_args=()
  if [ "$tls_flag" -eq 1 ]; then
    extra_args+=(--http 2 --ssl-certificate "$CERT_DIR/chain.crt" --ssl-keyfile "$CERT_DIR/leaf.key" --no-ws)
  elif [ "$mode" = "server-w5-ws" ]; then
    extra_args+=(--http 1 --ws)
  else
    extra_args+=(--http 1 --no-ws)
  fi
  PERNO_BENCH_MODE="$mode" PYTHONPATH="$REPO_DIR" \
    $pin granian --interface asgi --host 127.0.0.1 --port "$ready_port" \
      --workers "$cores" --runtime-threads 1 --log-level warning \
      "${extra_args[@]}" bench.python.app:app > "$LOG_DIR/srv_${tag}.log" 2>&1 &
  SRV_PID=$!
  SRV_PORT="$ready_port"
  for _ in $(seq 1 160); do
    if python -c "import socket; s=socket.create_connection(('127.0.0.1', ${SRV_PORT}), 0.2); s.close()" 2>/dev/null; then
      sleep 0.2
      return 0
    fi
    if ! kill -0 "$SRV_PID" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done
  echo "ERROR: granian server $tag failed to start" >&2
  cat "$LOG_DIR/srv_${tag}.log" >&2 || true
  kill "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
  return 1
}

stop_server() {
  if [ -n "${SRV_PID:-}" ]; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    for _ in $(seq 1 30); do
      if ! kill -0 "$SRV_PID" 2>/dev/null; then
        break
      fi
      sleep 0.05
    done
    kill -KILL "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
  fi
}

trap stop_server EXIT

launch_fw_server() {
  local fw="$1"
  local tag="$2"
  local cores="$3"
  local mode="$4"
  local cert="${5:-}"
  local key="${6:-}"

  case "$fw" in
    perno-web)
      if [ -n "$cert" ]; then
        start_server "$tag" "$cores" "$BIN_DIR/bench_perno_web" --mode "$mode" --cert "$cert" --key "$key"
      else
        start_server "$tag" "$cores" "$BIN_DIR/bench_perno_web" --mode "$mode"
      fi
      ;;
    perno-web-mojn)
      start_server "$tag" "$cores" "$BIN_DIR/bench_perno_web_mojn" --mode "$mode"
      ;;
    perno-http)
      if [ -n "$cert" ]; then
        start_server "$tag" "$cores" "$BIN_DIR/bench_perno_http_baseline" --mode "$mode" --cert "$cert" --key "$key"
      else
        start_server "$tag" "$cores" "$BIN_DIR/bench_perno_http_baseline" --mode "$mode"
      fi
      ;;
    axum)
      if [ -n "$cert" ]; then
        start_server "$tag" "$cores" "$BIN_DIR/perno_web_bench_rust" --fw axum --mode "$mode" --cert "$cert" --key "$key"
      else
        start_server "$tag" "$cores" "$BIN_DIR/perno_web_bench_rust" --fw axum --mode "$mode"
      fi
      ;;
    actix)
      if [ -n "$cert" ]; then
        start_server "$tag" "$cores" "$BIN_DIR/perno_web_bench_rust" --fw actix --mode "$mode" --cert "$cert" --key "$key"
      else
        start_server "$tag" "$cores" "$BIN_DIR/perno_web_bench_rust" --fw actix --mode "$mode"
      fi
      ;;
    fiber)
      start_server "$tag" "$cores" "$BIN_DIR/fiber_bench" --mode "$mode"
      ;;
    nethttp)
      if [ -n "$cert" ]; then
        start_server "$tag" "$cores" "$BIN_DIR/nethttp_bench" --mode "$mode" --cert "$cert" --key "$key"
      else
        start_server "$tag" "$cores" "$BIN_DIR/nethttp_bench" --mode "$mode"
      fi
      ;;
    fastapi)
      if [ -n "$cert" ]; then
        start_granian_server "$tag" "$cores" "$mode" 1
      else
        start_granian_server "$tag" "$cores" "$mode" 0
      fi
      ;;
    *)
      echo "Unknown framework: $fw" >&2
      return 1
      ;;
  esac
}

run_http_saturation() {
  local label="$1"
  local cores="$2"
  local url="$3"
  local method="${4:-GET}"
  local body="${5:-}"
  local conns="${6:-64}"
  local pin
  pin="$(gen_pin_prefix "$cores")"

  if [ "$HAS_WRK" -eq 1 ] && [ "$method" = "GET" ]; then
    $pin wrk -t 2 -c "$conns" -d "${WARMUP_SECS}s" "$url" >/dev/null 2>&1 || true
    $pin wrk -t 2 -c "$conns" -d "${MEASURE_SECS}s" --latency "$url" | tee "$LOG_DIR/wrk_${label}.log"
  elif [ "$HAS_WRK" -eq 1 ] && [ "$method" = "POST" ]; then
    $pin wrk -t 2 -c "$conns" -d "${WARMUP_SECS}s" -s "$WORK_DIR/w3_post.lua" "$url" >/dev/null 2>&1 || true
    $pin wrk -t 2 -c "$conns" -d "${MEASURE_SECS}s" --latency -s "$WORK_DIR/w3_post.lua" "$url" | tee "$LOG_DIR/wrk_${label}.log"
  elif [ "$HAS_OHA" -eq 1 ]; then
    local oha_args=(-c "$conns" --no-tui --http-version 1.1)
    if [ "$method" = "POST" ]; then
      oha_args+=(-m POST -H "Content-Type: application/json" -d "$body")
    fi
    $pin oha -z "${WARMUP_SECS}s" "${oha_args[@]}" "$url" >/dev/null 2>&1 || true
    $pin oha -z "${MEASURE_SECS}s" --output-format json "${oha_args[@]}" "$url" > "$LOG_DIR/oha_${label}.json"
  fi
}

run_h2_saturation() {
  local label="$1"
  local cores="$2"
  local url="$3"
  local clients="${4:-16}"
  local max_streams="${5:-32}"
  local pin
  pin="$(gen_pin_prefix "$cores")"

  if [ "$HAS_H2LOAD" -eq 1 ]; then
    $pin h2load -t 2 -c "$clients" -m "$max_streams" -D "$WARMUP_SECS" -W 0 --alpn-list=h2 --tls13-ciphers=TLS_AES_128_GCM_SHA256 "$url" >/dev/null 2>&1 || true
    $pin h2load -t 2 -c "$clients" -m "$max_streams" -D "$MEASURE_SECS" --alpn-list=h2 --tls13-ciphers=TLS_AES_128_GCM_SHA256 "$url" | tee "$LOG_DIR/h2load_${label}.log"
  fi
}

run_open_loop_http() {
  local label="$1"
  local cores="$2"
  local url="$3"
  local method="${4:-GET}"
  local body="${5:-}"
  local ca="${6:-}"
  local rate="${7:-$OPEN_LOOP_RATE}"
  local pin
  pin="$(gen_pin_prefix "$cores")"
  local extra=()
  if [ "$method" = "POST" ]; then
    extra+=(--method POST --body "$body" --content-type "application/json")
  fi
  if [ -n "$ca" ]; then
    extra+=(--ca "$ca")
  else
    extra+=(--h1-only)
  fi
  $pin "$BIN_DIR/bench_perno_web" --mode open-loop --url "$url" \
    --rate "$rate" --secs "$OPEN_LOOP_SECS" --conns 16 "${extra[@]}" | tee "$LOG_DIR/openloop_${label}.log"
}

frameworks_list() {
  local list=("perno-web" "perno-http" "axum" "actix" "fiber" "nethttp")
  if [ "$INCLUDE_PYTHON" -eq 1 ]; then
    list+=("fastapi")
  fi
  printf '%s\n' "${list[@]}"
}

run_smoke() {
  generate_certs
  build_all
  echo "=== Running Phase-1 Functional Smoke Checks (1s / single request per workload) ==="
  local payload='{"id":42,"name":"perno-web","active":true,"score":99.5}'

  for fw in $(frameworks_list); do
    echo "-- Smoke: $fw --"

    # W1
    launch_fw_server "$fw" "smoke_w1_${fw}" 1 "server-w1"
    local r1
    r1="$(curl -fsS --http1.1 "http://127.0.0.1:${SRV_PORT}/")"
    [ "$r1" = "Hello, World!" ] || { echo "FAIL W1 ($fw): got '$r1'" >&2; exit 1; }
    stop_server

    # W2
    launch_fw_server "$fw" "smoke_w2_${fw}" 1 "server-w2"
    local r2
    r2="$(curl -fsS --http1.1 "http://127.0.0.1:${SRV_PORT}/api/v1/orgs/modular/users/42?active=true")"
    [ "$r2" = "org=modular,id=42,active=true" ] || { echo "FAIL W2 ($fw): got '$r2'" >&2; exit 1; }
    stop_server

    # W3
    launch_fw_server "$fw" "smoke_w3_${fw}" 1 "server-w3"
    local r3
    r3="$(curl -fsS --http1.1 -X POST -H "Content-Type: application/json" -d "$payload" "http://127.0.0.1:${SRV_PORT}/api/v1/echo")"
    python - "$fw" "$r3" <<'PY'
import json, sys
fw, raw = sys.argv[1], sys.argv[2]
d = json.loads(raw)
assert d["id"] == 42 and d["name"] == "perno-web" and d["active"] is True and d["ok"] is True, (fw, d)
PY
    stop_server

    # W4 H1.1
    launch_fw_server "$fw" "smoke_w4h1_${fw}" 1 "server-w4-h1"
    local r4_hdr="$WORK_DIR/smoke_w4h1_${fw}.hdr"
    local r4_body
    r4_body="$(curl -fsS --http1.1 -D "$r4_hdr" "http://127.0.0.1:${SRV_PORT}/api/v1/item")"
    [ "$r4_body" = "perno-bench:v1" ] || { echo "FAIL W4-H1 ($fw): body='$r4_body'" >&2; exit 1; }
    grep -qi "^x-request-id:" "$r4_hdr" || { echo "FAIL W4-H1 ($fw): missing x-request-id" >&2; exit 1; }
    grep -qi "^x-content-type-options: nosniff" "$r4_hdr" || { echo "FAIL W4-H1 ($fw): missing nosniff" >&2; exit 1; }
    stop_server

    # W4 H2 TLS 1.3 (skip fiber cleanly)
    if [ "$fw" != "fiber" ]; then
      launch_fw_server "$fw" "smoke_w4h2_${fw}" 1 "server-w4-h2-tls" "$CERT_DIR/chain.crt" "$CERT_DIR/leaf.key"
      local r4h2_hdr="$WORK_DIR/smoke_w4h2_${fw}.hdr"
      local r4h2_body
      r4h2_body="$(curl -fsS --http2 --cacert "$CERT_DIR/ca.crt" -D "$r4h2_hdr" "https://127.0.0.1:${SRV_PORT}/api/v1/item")"
      [ "$r4h2_body" = "perno-bench:v1" ] || { echo "FAIL W4-H2 ($fw): body='$r4h2_body'" >&2; exit 1; }
      grep -qi "^x-request-id:" "$r4h2_hdr" || { echo "FAIL W4-H2 ($fw): missing x-request-id" >&2; exit 1; }
      local ol_h2_out
      ol_h2_out="$("$BIN_DIR/bench_perno_web" --mode open-loop --url "https://127.0.0.1:${SRV_PORT}/api/v1/item" --rate 20 --secs 1 --conns 2 --ca "$CERT_DIR/ca.crt")"
      python - "$fw" "$ol_h2_out" <<'PY'
import re, sys
fw, out = sys.argv[1], sys.argv[2]
m = re.search(r"ok=\s*(\d+)\s+err=\s*(\d+)", out)
assert m and int(m.group(1)) >= 15 and int(m.group(2)) == 0, f"FAIL W4-H2-TLS13 ({fw}): {out}"
PY
      stop_server
    else
      echo "   W4-H2-TLS ($fw): N/A (H1.1-only)"
    fi

    # W5 WebSocket echo (1-second open-loop check via bench_ws_echo)
    launch_fw_server "$fw" "smoke_w5_${fw}" 1 "server-w5-ws"
    local ws_out
    ws_out="$("$BIN_DIR/bench_ws_echo" --mode open-loop --host 127.0.0.1 --port "$SRV_PORT" --path /ws --conns 2 --rate 50 --secs 1)"
    echo "   W5 ($fw): $ws_out"
    python - "$fw" "$ws_out" <<'PY'
import re, sys
fw, out = sys.argv[1], sys.argv[2]
m = re.search(r"ok=\s*(\d+)\s+err=\s*(\d+)", out)
assert m and int(m.group(1)) >= 40 and int(m.group(2)) == 0, f"FAIL W5 ({fw}): {out}"
PY
    stop_server
  done

  # Smoke test optional Mojn[T] W3 server if built
  if [ "$HAS_MOJN_BENCH" -eq 1 ]; then
    echo "-- Smoke: perno-web-mojn (W3) --"
    launch_fw_server "perno-web-mojn" "smoke_w3_perno-web-mojn" 1 "server-w3"
    local r3_mojn
    r3_mojn="$(curl -fsS --http1.1 -X POST -H "Content-Type: application/json" -d "$payload" "http://127.0.0.1:${SRV_PORT}/api/v1/echo")"
    python - "$r3_mojn" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["id"] == 42 and d["name"] == "perno-web" and d["active"] is True and d["ok"] is True, ("perno-web-mojn", d)
PY
    stop_server
  fi

  # Smoke test bench_perno_web open-loop client on W1
  launch_fw_server "perno-web" "smoke_ol" 1 "server-w1"
  local ol_out
  ol_out="$("$BIN_DIR/bench_perno_web" --mode open-loop --url "http://127.0.0.1:${SRV_PORT}/" --rate 100 --secs 1 --conns 2 --h1-only)"
  echo "   Open-Loop HTTP client smoke: $ol_out"
  stop_server

  echo "=== ALL PHASE-1 SMOKE CHECKS PASSED ==="
}

run_w1() {
  echo "=== W1: 1-Route Plaintext (1-core & ${MULTI_CORES}-core) ==="
  for cores in 1 "$MULTI_CORES"; do
    for fw in $(frameworks_list); do
      local tag="w1_${fw}_${cores}c"
      launch_fw_server "$fw" "$tag" "$cores" "server-w1"
      run_http_saturation "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}/" "GET" "" 64
      if [ "$cores" -eq "$MULTI_CORES" ]; then
        run_open_loop_http "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}/" "GET" "" ""
      fi
      stop_server
    done
  done
}

run_w2() {
  echo "=== W2: 50-Route Radix + Path-Param & Query Extraction ==="
  local url_path="/api/v1/orgs/modular/users/42?active=true"
  for cores in 1 "$MULTI_CORES"; do
    for fw in $(frameworks_list); do
      local tag="w2_${fw}_${cores}c"
      launch_fw_server "$fw" "$tag" "$cores" "server-w2"
      run_http_saturation "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}${url_path}" "GET" "" 64
      if [ "$cores" -eq "$MULTI_CORES" ]; then
        run_open_loop_http "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}${url_path}" "GET" "" ""
      fi
      stop_server
    done
  done
}

run_w3() {
  echo "=== W3: JSON Request + Response Round-Trip ==="
  local payload='{"id":42,"name":"perno-web","active":true,"score":99.5}'
  local w3_fws=("perno-web")
  if [ "$HAS_MOJN_BENCH" -eq 1 ]; then
    w3_fws+=("perno-web-mojn")
  fi
  for fw in $(frameworks_list); do
    if [ "$fw" != "perno-web" ]; then
      w3_fws+=("$fw")
    fi
  done
  for cores in 1 "$MULTI_CORES"; do
    for fw in "${w3_fws[@]}"; do
      local tag="w3_${fw}_${cores}c"
      launch_fw_server "$fw" "$tag" "$cores" "server-w3"
      run_http_saturation "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}/api/v1/echo" "POST" "$payload" 64
      if [ "$cores" -eq "$MULTI_CORES" ]; then
        run_open_loop_http "$tag" "$cores" "http://127.0.0.1:${SRV_PORT}/api/v1/echo" "POST" "$payload" ""
      fi
      stop_server
    done
  done
}

run_w4() {
  echo "=== W4: Stacked Middleware (State + RequestId + Security Headers) over H1.1 & H2 TLS 1.3 ==="
  for cores in 1 "$MULTI_CORES"; do
    for fw in $(frameworks_list); do
      local tag_h1="w4_h1_${fw}_${cores}c"
      launch_fw_server "$fw" "$tag_h1" "$cores" "server-w4-h1"
      run_http_saturation "$tag_h1" "$cores" "http://127.0.0.1:${SRV_PORT}/api/v1/item" "GET" "" 64
      if [ "$cores" -eq "$MULTI_CORES" ]; then
        run_open_loop_http "$tag_h1" "$cores" "http://127.0.0.1:${SRV_PORT}/api/v1/item" "GET" "" ""
      fi
      stop_server

      if [ "$fw" != "fiber" ]; then
        local tag_h2="w4_h2tls_${fw}_${cores}c"
        launch_fw_server "$fw" "$tag_h2" "$cores" "server-w4-h2-tls" "$CERT_DIR/chain.crt" "$CERT_DIR/leaf.key"
        run_h2_saturation "$tag_h2" "$cores" "https://127.0.0.1:${SRV_PORT}/api/v1/item" 16 32
        if [ "$cores" -eq "$MULTI_CORES" ]; then
          run_open_loop_http "$tag_h2" "$cores" "https://127.0.0.1:${SRV_PORT}/api/v1/item" "GET" "" "$CERT_DIR/ca.crt"
        fi
        stop_server
      fi
    done
  done
}

run_w5() {
  echo "=== W5: WebSocket Echo Throughput & Open-Loop Latency ==="
  for cores in 1 "$MULTI_CORES"; do
    local pin
    pin="$(gen_pin_prefix "$cores")"
    for fw in $(frameworks_list); do
      local tag="w5_${fw}_${cores}c"
      launch_fw_server "$fw" "$tag" "$cores" "server-w5-ws"
      $pin "$BIN_DIR/bench_ws_echo" --mode throughput --host 127.0.0.1 --port "$SRV_PORT" \
        --path /ws --conns "$WS_CONNS" --warmup "$WARMUP_SECS" --secs "$MEASURE_SECS" --payload-bytes 32 | tee "$LOG_DIR/ws_tp_${tag}.log"
      if [ "$cores" -eq "$MULTI_CORES" ]; then
        $pin "$BIN_DIR/bench_ws_echo" --mode open-loop --host 127.0.0.1 --port "$SRV_PORT" \
          --path /ws --conns "$WS_OL_CONNS" --rate "$OPEN_LOOP_RATE" --secs "$OPEN_LOOP_SECS" --payload-bytes 32 | tee "$LOG_DIR/ws_ol_${tag}.log"
      fi
      stop_server
    done
  done
}

generate_report() {
  local stack_pins
  stack_pins="$(python - "$REPO_DIR/pixi.toml" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
pins = []
for pkg in ("perno", "perno-tls", "perno-http", "mojn"):
    m = re.search(rf'^{pkg}\s*=\s*\{{[^}}]*rev\s*=\s*"([0-9a-f]+)"', txt, re.M)
    if m:
        label = f"optional {pkg}" if pkg == "mojn" else pkg
        pins.append(f"{label}@{m.group(1)[:12]} ({m.group(1)})")
print("; ".join(pins))
PY
)"
  python - "$LOG_DIR" "$REPORT" "$HW_MODEL" "$RAM_DETAIL" "$OS_DETAIL" "$MOJO_VER" "$RUST_VER" "$GO_VER" "$PY_VER" "$FASTAPI_VER" "$OSSL_VER" "$WRK_VER" "$OHA_VER" "$H2LOAD_VER" "$P_CORES" "$MULTI_CORES" "$WARMUP_SECS" "$MEASURE_SECS" "$OPEN_LOOP_RATE" "$INCLUDE_PYTHON" "$stack_pins" "$HAS_MOJN_BENCH" <<'PY'
import json, os, re, sys

(log_dir, report_path, hw, ram_det, os_det, mojo_v, rust_v, go_v, py_v, fastapi_v, ossl_v,
 wrk_v, oha_v, h2l_v, p_cores, multi_cores, warmup_s, meas_s, ol_rate, inc_py, stack_pins, has_mojn) = sys.argv[1:]

fws = ["perno-web", "perno-http", "axum", "actix", "fiber", "nethttp"]
if int(inc_py) == 1:
    fws.append("fastapi")

def parse_sat_rps(tag):
    wrk_p = os.path.join(log_dir, f"wrk_{tag}.log")
    if os.path.exists(wrk_p):
        txt = open(wrk_p).read()
        m = re.search(r"Requests/sec:\s+([0-9.]+)", txt)
        if m:
            return float(m.group(1))
    oha_p = os.path.join(log_dir, f"oha_{tag}.json")
    if os.path.exists(oha_p):
        d = json.load(open(oha_p))
        if float(d.get("summary", {}).get("successRate") or 0.0) > 0:
            return float(d["summary"]["requestsPerSec"])
    return None

def parse_h2load_rps(tag):
    p = os.path.join(log_dir, f"h2load_{tag}.log")
    if not os.path.exists(p):
        return None
    txt = open(p).read()
    m = re.search(r"finished in [^,]+,\s+([0-9.]+)\s+req/s", txt)
    return float(m.group(1)) if m else None

def parse_kv(path, prefix):
    if not os.path.exists(path):
        return None
    for line in open(path):
        if prefix in line:
            kv = {}
            toks = line.split()[1:]
            i = 0
            while i < len(toks):
                if "=" in toks[i]:
                    k, v = toks[i].split("=", 1)
                    if v == "" and i + 1 < len(toks):
                        kv[k] = toks[i + 1]
                        i += 2
                        continue
                    kv[k] = v
                i += 1
            return kv
    return None

def fmt_rps(val):
    return f"{val:,.0f}" if val is not None else "—"

def fmt_ol(kv):
    if not kv:
        return "—"
    return f"{float(kv['p50_us']):.1f} / {float(kv['p99_us']):.1f} / {float(kv['p999_us']):.1f}"

lines = []
lines.append("# Perno-Web Comparative Benchmark Report\n")
lines.append("## 1. Environment & Methodology\n")
lines.append(f"- **Hardware:** {hw} (`{p_cores}` P-cores, multi-core bench `{multi_cores}` workers, RAM `{ram_det}`)")
lines.append(f"- **OS / Kernel:** {os_det}")
lines.append(f"- **Mojo:** `{mojo_v}` (`mojo build --Werror -O3`)")
lines.append(f"- **Pinned Stack SHAs:** `{stack_pins}`")
lines.append(f"- **Rust:** `{rust_v}` (`cargo build --release`)")
lines.append(f"- **Go:** `{go_v}` (`go build`)")
if int(inc_py) == 1:
    lines.append(f"- **Python:** `{py_v}` (`{fastapi_v}`)")
lines.append(f"- **OpenSSL:** `{ossl_v}`")
lines.append(f"- **Load Generators:** wrk=`{wrk_v or 'n/a'}`, oha=`{oha_v or 'n/a'}`, h2load=`{h2l_v or 'n/a'}`, plus open-loop Mojo `HdrLatencyHistogram` (`{ol_rate}` req/s)")
lines.append(f"- **Fairness Controls:** Release builds, `{warmup_s}s` warmup + `{meas_s}s` measured window, separate server vs. generator cores/processes, identical payloads and TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`, ECDSA P-256).\n")

lines.append("### Reproduction Commands\n```bash")
lines.append("pixi install -e bench")
lines.append("pixi run -e bench bench-w1")
lines.append("pixi run -e bench bench-w2")
lines.append("pixi run -e bench bench-w3")
lines.append("pixi run -e bench bench-w4")
lines.append("pixi run -e bench bench-w5")
lines.append("pixi run -e bench bench-all")
lines.append("```\n")

def add_http_section(title, prefix, custom_rows=None):
    lines.append(f"## {title}\n")
    lines.append(f"| Framework | 1-Core RPS | {multi_cores}-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |")
    lines.append("| :--- | :---: | :---: | :---: |")
    rows = custom_rows if custom_rows is not None else [(fw, f"`{fw}`") for fw in fws]
    for fw, label in rows:
        r1 = parse_sat_rps(f"{prefix}_{fw}_1c")
        rm = parse_sat_rps(f"{prefix}_{fw}_{multi_cores}c")
        ol = parse_kv(os.path.join(log_dir, f"openloop_{prefix}_{fw}_{multi_cores}c.log"), "OPEN_LOOP")
        lines.append(f"| {label} | {fmt_rps(r1)} | {fmt_rps(rm)} | {fmt_ol(ol)} |")
    lines.append("")

add_http_section("2. W1 — 1-Route Plaintext (`GET /` -> `Hello, World!`, H1.1 Keep-Alive)", "w1")
add_http_section("3. W2 — 50-Route Radix + Path-Param & Query Extraction (`GET /api/v1/orgs/{org}/users/{id}?active=true`)", "w2")

w3_rows = [("perno-web", "`perno-web` (`Json[T]`)")]
if int(has_mojn) == 1 or parse_sat_rps("w3_perno-web-mojn_1c") is not None:
    w3_rows.append(("perno-web-mojn", "`perno-web-mojn` (`Mojn[T]`)"))
for fw in fws:
    if fw != "perno-web":
        w3_rows.append((fw, f"`{fw}`"))
add_http_section("4. W3 — JSON Request + Response Round-Trip (`POST /api/v1/echo`)", "w3", custom_rows=w3_rows)

lines.append("## 5. W4 — Stacked Middleware (`State` + `RequestId` + Security Headers) over H1.1 & H2 TLS 1.3\n")
lines.append(f"| Framework | H1.1 1-Core RPS | H1.1 {multi_cores}-Core RPS | H1.1 Open-Loop p50/p99/p99.9 (µs) | H2 TLS 1.3 1-Core RPS | H2 TLS 1.3 {multi_cores}-Core RPS | H2 Open-Loop p50/p99/p99.9 (µs) |")
lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
for fw in fws:
    h1_1 = parse_sat_rps(f"w4_h1_{fw}_1c")
    h1_m = parse_sat_rps(f"w4_h1_{fw}_{multi_cores}c")
    h1_ol = parse_kv(os.path.join(log_dir, f"openloop_w4_h1_{fw}_{multi_cores}c.log"), "OPEN_LOOP")
    if fw == "fiber":
        h2_1_s = "N/A (H1.1-only)"
        h2_m_s = "N/A (H1.1-only)"
        h2_ol_s = "N/A (H1.1-only)"
    else:
        h2_1_s = fmt_rps(parse_h2load_rps(f"w4_h2tls_{fw}_1c"))
        h2_m_s = fmt_rps(parse_h2load_rps(f"w4_h2tls_{fw}_{multi_cores}c"))
        h2_ol = parse_kv(os.path.join(log_dir, f"openloop_w4_h2tls_{fw}_{multi_cores}c.log"), "OPEN_LOOP")
        h2_ol_s = fmt_ol(h2_ol)
    lines.append(f"| `{fw}` | {fmt_rps(h1_1)} | {fmt_rps(h1_m)} | {fmt_ol(h1_ol)} | {h2_1_s} | {h2_m_s} | {h2_ol_s} |")
lines.append("")

lines.append("## 6. W5 — RFC 6455 WebSocket Echo Throughput & Open-Loop Latency\n")
lines.append(f"| Framework | 1-Core msg/s | {multi_cores}-Core msg/s | {multi_cores}-Core MB/s | Open-Loop p50 / p99 / p99.9 (µs) |")
lines.append("| :--- | :---: | :---: | :---: | :---: |")
for fw in fws:
    tp1 = parse_kv(os.path.join(log_dir, f"ws_tp_w5_{fw}_1c.log"), "WS_THROUGHPUT")
    tpm = parse_kv(os.path.join(log_dir, f"ws_tp_w5_{fw}_{multi_cores}c.log"), "WS_THROUGHPUT")
    ol = parse_kv(os.path.join(log_dir, f"ws_ol_w5_{fw}_{multi_cores}c.log"), "WS_OPEN_LOOP")
    s1 = f"{float(tp1['msg_per_s']):,.0f}" if tp1 else "—"
    sm = f"{float(tpm['msg_per_s']):,.0f}" if tpm else "—"
    smb = f"{float(tpm['mb_per_s']):.2f}" if tpm else "—"
    lines.append(f"| `{fw}` | {s1} | {sm} | {smb} | {fmt_ol(ol)} |")
lines.append("")

lines.append("## 7. Honest Protocol & Architectural Notes\n")
lines.append("- **Go `fiber` (`fasthttp`) HTTP/1.1-only scope:** `fiber` is built on `fasthttp` which only supports HTTP/1.1 (no HTTP/2 framing or ALPN `h2`) and reuses mutable non-owning slices invalidated after handler return. Therefore `fiber` is transparently marked `N/A (H1.1-only)` on W4 H2 TLS 1.3.")
lines.append("- **macOS vs. Linux `SO_REUSEPORT`:** On macOS Apple Silicon (no kernel `SO_REUSEPORT` round-robin load balancing), `perno-http`/`perno-web` Shard 0 accepts connections and hands off FDs across P-core shards via lock-free SPSC rings, whereas on Linux each shard binds independently with `SO_REUSEPORT` and `taskset` isolates server cores from load-generator cores.")
lines.append("- **`perno-web` vs. `perno-http` baseline:** `perno-http` represents the raw zero-overhead HTTP/1.1 + HTTP/2 server baseline without radix tree dispatch, typed extractors, or middleware layers, allowing direct measurement of `perno-web` abstraction cost.")
lines.append("- **W3 `perno-web` (`Json[T]`) vs. `perno-web-mojn` (`Mojn[T]`):** `perno-web` (`Json[T]`) uses the zero-dependency built-in pure-Mojo JSON engine (`MaybeUninit[T]`, borrowed `Span` key matching, Eisel-Lemire/Dragonbox, 16-byte SIMD string escaping, pooled `ResponseScratchPool`). `perno-web-mojn` (`Mojn[T]`) is the strictly opt-in sibling package backed by `mojn` v0.3 (`ByteBufferSink` over `ResponseScratchPool`, `Mode.strict`, `ParseLimits.web`, deterministic `io_fill_random` seeding), built exclusively under `pixi run -e mojn` so core `perno-web` and `[feature.bench]` remain 100% `mojn`-free.")

with open(report_path, "w") as f:
    f.write("\n".join(lines) + "\n")
print("Wrote", report_path)
PY
}

case "$SUBCMD" in
  smoke)
    run_smoke
    ;;
  w1)
    generate_certs
    build_all
    run_w1
    generate_report
    ;;
  w2)
    generate_certs
    build_all
    run_w2
    generate_report
    ;;
  w3)
    generate_certs
    build_all
    run_w3
    generate_report
    ;;
  w4)
    generate_certs
    build_all
    run_w4
    generate_report
    ;;
  w5)
    generate_certs
    build_all
    run_w5
    generate_report
    ;;
  all)
    rm -f "$LOG_DIR"/*.log "$LOG_DIR"/*.json
    generate_certs
    build_all
    run_w1
    run_w2
    run_w3
    run_w4
    run_w5
    generate_report
    ;;
  *)
    echo "Usage: $0 [smoke|w1|w2|w3|w4|w5|all]" >&2
    exit 1
    ;;
esac
