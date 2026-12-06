#!/usr/bin/env bash
# Links the node to the separate Keylime verifier.  No private key moves:
#
#   node-request            (node)      make the node's tenant key, which stays
#                                       on the node, and print a CSR plus the
#                                       swtpm EK CA certificates
#   verifier-sign REQUEST   (verifier)  install those EK CA certificates, sign
#                                       the CSR with the Keylime CA, print the CA
#                                       certificate and the signed certificate
#   node-install REPLY UUID (node)      install both, check them, start the
#                                       agent and wait for it to register
#
# deploy.sh runs each step over Systems Manager and carries REQUEST and REPLY
# (base64 JSON, public material only) between the instances.  Output for the
# next step is the single line that starts with "EC528-LINK ".
set -euo pipefail

cv_ca=/var/lib/keylime/cv_ca
cert_store=/var/lib/keylime/tpm_cert_store
ek_ca_names='swtpm-localca-rootca-cert.pem issuercert.pem'

base64_argument() {
  case "${1:-}" in
    ''|*[!A-Za-z0-9+/=]*) echo "a base64 argument is required" >&2; exit 64 ;;
  esac
}

wait_for_file_line() {
  # wait_for_file_line FILE SECONDS WORD...: until FILE's content is one of WORD
  file=$1 seconds=$2
  shift 2
  for _attempt in $(seq 1 $((seconds / 5))); do
    state=$(cat "$file" 2>/dev/null || true)
    for word in "$@"; do [ "$state" = "$word" ] && return 0; done
    sleep 5
  done
  echo "$file did not reach: $*" >&2
  exit 75
}

case "${1:-}" in
  node-request)
    [ "$#" -eq 1 ] || exit 64
    wait_for_file_line /var/lib/ec528-bootstrap-result 1200 keylime-bootstrap-pending keylime-ready
    install -d -o keylime -g keylime -m 0700 "$cv_ca"
    if [ ! -s "$cv_ca/client-private.pem" ]; then
      (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
        -out "$cv_ca/client-private.pem")
    fi
    chown keylime:keylime "$cv_ca/client-private.pem"
    chmod 0600 "$cv_ca/client-private.pem"
    openssl req -new -key "$cv_ca/client-private.pem" -subj /CN=ec528-node-tenant \
      -out /run/ec528-node-tenant.csr
    request=$(/usr/bin/python3 -I - "$ek_ca_names" <<'PY'
import base64, json, pathlib, sys
names = sys.argv[1].split()
document = {
    "csr": pathlib.Path("/run/ec528-node-tenant.csr").read_text(encoding="ascii"),
    "ek_ca": {name: pathlib.Path("/var/lib/swtpm-localca", name).read_text(encoding="ascii") for name in names},
}
print(base64.b64encode(json.dumps(document).encode()).decode())
PY
)
    rm -f /run/ec528-node-tenant.csr
    echo "EC528-LINK $request"
    ;;

  verifier-sign)
    [ "$#" -eq 2 ] || exit 64
    base64_argument "$2"
    wait_for_file_line /var/lib/ec528-verifier-state 1200 verifier-ready
    # Keylime may log to stdout; only the "EC528-LINK " line is read.
    /usr/bin/python3 -I - "$2" "$ek_ca_names" "$cert_store" "$cv_ca" <<'PY'
import base64, datetime, json, os, pathlib, sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from keylime import ca_util

request = json.loads(base64.b64decode(sys.argv[1], validate=True))
names = sys.argv[2].split()
cert_store = pathlib.Path(sys.argv[3])
cv_ca = pathlib.Path(sys.argv[4])
if set(request) != {"csr", "ek_ca"} or set(request["ek_ca"]) != set(names):
    raise SystemExit("unexpected link request")

# The node's swtpm EK CA certificates, so the registrar side can check EKs too.
cert_store.mkdir(parents=True, exist_ok=True)
for name in names:
    pem = request["ek_ca"][name].encode("ascii")
    x509.load_pem_x509_certificate(pem)
    target = cert_store / f"ec528-node-{name}"
    target.write_bytes(pem)
    target.chmod(0o644)

csr = x509.load_pem_x509_csr(request["csr"].encode("ascii"))
if not csr.is_signature_valid:
    raise SystemExit("CSR signature is invalid")
if csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != "ec528-node-tenant":
    raise SystemExit("unexpected CSR subject")

# Read the CA key from Keylime's keystore, in place; it is never written out.
# Keylime's API for the keystore password differs across releases.
if hasattr(ca_util, "read_password"):
    try:
        ca_util.read_password(None)
    except TypeError:
        ca_util.read_password()
elif hasattr(ca_util, "setpassword"):
    ca_util.setpassword("default")
else:
    raise SystemExit("unsupported Keylime CA keystore")
os.chdir(cv_ca)
private, _ = ca_util.read_private(False)
ca_private_pem = private["ca"]
if isinstance(ca_private_pem, str):
    ca_private_pem = ca_private_pem.encode("ascii")
ca_key = serialization.load_pem_private_key(ca_private_pem, password=None)
ca_cert_pem = (cv_ca / "cacert.crt").read_bytes()
ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
now = datetime.datetime.now(datetime.timezone.utc)
certificate = (
    x509.CertificateBuilder()
    .subject_name(csr.subject)
    .issuer_name(ca_cert.subject)
    .public_key(csr.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=30))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    .sign(ca_key, hashes.SHA256())
)
reply = {
    "cacert": ca_cert_pem.decode("ascii"),
    "client_cert": certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
}
print("EC528-LINK " + base64.b64encode(json.dumps(reply).encode()).decode())
PY
    restorecon -R "$cert_store" 2>/dev/null || true
    ;;

  node-install)
    [ "$#" -eq 3 ] || exit 64
    base64_argument "$2"
    case "$3" in
      ????????-????-????-????-????????????) ;;
      *) echo "a Keylime agent UUID is required" >&2; exit 64 ;;
    esac
    /usr/bin/python3 -I - "$2" "$cv_ca" <<'PY'
import base64, json, pathlib, sys
reply = json.loads(base64.b64decode(sys.argv[1], validate=True))
if set(reply) != {"cacert", "client_cert"}:
    raise SystemExit("unexpected link reply")
cv_ca = pathlib.Path(sys.argv[2])
for name, field in (("cacert.crt", "cacert"), ("client-cert.crt", "client_cert")):
    (cv_ca / name).write_text(reply[field], encoding="ascii")
PY
    openssl verify -CAfile "$cv_ca/cacert.crt" "$cv_ca/client-cert.crt" >/dev/null
    [ "$(openssl x509 -in "$cv_ca/client-cert.crt" -noout -pubkey)" = \
      "$(openssl pkey -in "$cv_ca/client-private.pem" -pubout)" ] || {
      echo "the signed certificate is not for this node's key" >&2
      exit 65
    }
    chown keylime:keylime "$cv_ca/cacert.crt" "$cv_ca/client-cert.crt"
    chmod 0644 "$cv_ca/cacert.crt" "$cv_ca/client-cert.crt"
    restorecon -R "$cv_ca" 2>/dev/null || true
    systemctl restart keylime_agent
    for _attempt in $(seq 1 30); do
      if keylime_tenant -c reglist 2>&1 | grep -q "\"$3\""; then
        echo "EC528-LINK registered"
        exit 0
      fi
      sleep 5
    done
    echo "the agent did not register with the remote registrar" >&2
    journalctl -u keylime_agent -n 40 --no-pager >&2 || true
    exit 75
    ;;

  *)
    echo "usage: verifier-link.sh node-request | verifier-sign REQUEST | node-install REPLY UUID" >&2
    exit 64
    ;;
esac
