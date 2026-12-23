#!/bin/bash
set -eo pipefail

LOGFILE=h3server.log
if ! [ -e "h3spec-linux-x86_64" ] ; then
    # if we don't already have a h3spec executable, wget it from github
    wget https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.13/h3spec-linux-x86_64
    chmod +x h3spec-linux-x86_64
fi

# Use Cargo's output directory even when target-dir is configured.
cargo build --locked --example server
TARGET_DIR=$(cargo metadata --locked --no-deps --format-version 1 |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')

"$TARGET_DIR/debug/examples/server" --listen=127.0.0.1:4433 --h3spec &> "$LOGFILE" &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true' EXIT

sleep 1s
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$LOGFILE"
    exit 1
fi

H3SPEC_STATUS=0
./h3spec-linux-x86_64 127.0.0.1 4433 -n \
    --skip "/QUIC servers/MUST send missing_extension TLS alert if the quic_transport_parameters extension does not included [TLS 8.2]/" \
    --skip "/HTTP/3 servers/MUST send QPACK_ENCODER_STREAM_ERROR if a new dynamic table capacity value exceeds the limit [QPACK 4.1.3]/" \
    --skip "/HTTP/3 servers/MUST send QPACK_DECODER_STREAM_ERROR if Insert Count Increment is 0 [QPACK 4.4.3]/" \
    --skip "/HTTP/3 servers/MUST send H3_MESSAGE_ERROR if a pseudo-header is duplicated [HTTP/3 4.1.1]/" || H3SPEC_STATUS=$?

if [ "${H3SPEC_STATUS}" -eq 0 ]; then
    echo "h3spec passed!"
else
    echo "h3spec failed! Server Logs:"
    cat "$LOGFILE"
fi
exit "${H3SPEC_STATUS}"
