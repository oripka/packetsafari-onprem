# TLS in the frontend container

The frontend container (nginx) can terminate TLS itself. No extra container, proxy or load balancer is needed.
The script is `frontend/config/start-frontend.sh` in the main repository; the settings go into the runtime env file.

| `PACKETSAFARI_TLS_MODE` | Use it when | Certificate |
|---|---|---|
| `off` (default) | A CDN or a TLS proxy run by someone else is in front (shared SaaS, a customer's load balancer). | none |
| `files` | Air-gapped or internal-CA installs. | `fullchain.pem` and `privkey.pem` in `<runtime root>/configuration/tls/` |
| `acme` | The server is reachable from the certificate authority (a public server, or an internal ACME CA). | nginx obtains and renews it; state in `<runtime root>/state/acme/` |

In both TLS modes port 443 serves the application (TLS 1.2 and 1.3, HTTP/2, HSTS), port 80 redirects to HTTPS, and
port 3000 keeps serving plain HTTP for checks from the host itself.

## Turning it on

One command checks everything first, changes the configuration, restarts the frontend, confirms that the right
certificate is served, and puts the previous state back if it is not:

```
# Public server (for example a rented dedicated server): certificate from Let's Encrypt, renewed automatically
sudo packetsafari-ops tls enable --mode acme --hostname ps.example.org --email ops@example.org --accept-tos

# Internal CA or air-gapped: your own certificate (server certificate first, then the chain) and key
sudo packetsafari-ops tls enable --mode files --hostname ps.intra.example --cert cert.pem --key key.pem

sudo packetsafari-ops tls status     # what is served, for which name, until when
sudo packetsafari-ops tls disable    # back to the state before `enable`
```

- Renewing a `files` certificate is the same `enable` command with the new files.
- `packetsafari-ops tls status` exits with an error for an expired or wrong-name certificate or when nothing
  answers on the HTTPS port; use it in monitoring. `packetsafari-ops doctor` shows the same as a `tls` warning (it
  never blocks an upgrade) and warns 30 days before a `files` certificate expires (14 days for `acme`, where it
  means the automatic renewal is not working).
- The command refuses, with the reason and what to do, when: the certificate is not for the host name, the key does
  not belong to it, it is expired, port 80 or 443 is taken by another program, the host name does not resolve
  (`acme`), or the installed release is older than the TLS support.
- The public address changes to `https://<host name>`: all application containers restart once (a short
  interruption) and users sign in again.
- Scripts and API clients must trust the issuing CA. For an internal CA, give them its root certificate.

The settings below are what the command writes; set them by hand only if you manage the env file yourself.

## Settings

Always, for a TLS install:

```
PACKETSAFARI_TLS_HTTP_PUBLISH=80
PACKETSAFARI_TLS_HTTPS_PUBLISH=443
PACKETSAFARI_FRONTEND_PUBLISH=127.0.0.1:3000
APP_BASE_URL=https://<host name>
PACKETSAFARI_PUBLIC_BASE_URL=https://<host name>
PACKETSAFARI_AUTH_COOKIE_SECURE=true
```

`files`:

```
PACKETSAFARI_TLS_MODE=files
```

Put the certificate chain and the key into `<runtime root>/configuration/tls/` (`fullchain.pem`, `privkey.pem`, key
readable by root only). To renew, replace both files and restart the frontend container.

`acme` with Let's Encrypt (a public server, for example a dedicated host at a hosting provider):

```
PACKETSAFARI_TLS_MODE=acme
PACKETSAFARI_TLS_DOMAIN=<host name>
PACKETSAFARI_TLS_ACME_CONTACT=<e-mail address of the operator>
PACKETSAFARI_TLS_ACME_ACCEPT_TOS=true
```

`PACKETSAFARI_TLS_ACME_ACCEPT_TOS=true` is the operator's acceptance of the certificate authority's terms of
service; the container refuses to start in `acme` mode without it. The host name must resolve to the server and
ports 80 and 443 must be reachable from the internet (HTTP-01 challenge). Renewal is automatic.

`acme` with an internal ACME authority (for example step-ca): add

```
PACKETSAFARI_TLS_ACME_DIRECTORY=https://<ca host>/acme/<provisioner>/directory
PACKETSAFARI_TLS_ACME_CA_FILE=/etc/packetsafari/tls/acme-ca.pem
```

and put the authority's root certificate into `<runtime root>/configuration/tls/acme-ca.pem`.

### ACME goes through the egress proxy (opt-in)

App containers have no route out (network isolation, no NAT); only `egress-ironproxy` reaches outside
networks. ACME is off by default, so air-gapped installs keep certificate files or an internal CA. With
`--mode acme`, `packetsafari-ops`:

- allowlists the certificate authority's host in `egress-ironproxy` (the host of `PACKETSAFARI_TLS_ACME_DIRECTORY`,
  default `acme-v02.api.letsencrypt.org`), as an `egress-allowlist.production.yaml` entry managed by
  `packetsafari-egress-acme`;
- renders the frontend on the `egressclients` network with `HTTPS_PROXY=http://egress-ironproxy:10000` and the
  proxy CA at `/etc/packetsafari/egress-proxy/ca.crt` (`PACKETSAFARI_TLS_ACME_PROXY_CA_FILE`), then restarts
  `egress-ironproxy` and the frontend.

`tls disable` or `--mode files` removes the allowlist entry and takes the frontend off `egressclients` again.
The certificate authority still reaches the server inbound on port 80 (HTTP-01).

Open item: the nginx ACME module in the frontend image has no forward-proxy setting (checked 1 Dec 2026 in the
module's directives: `acme_issuer` takes `uri`, `account_key`, `challenge`, `contact`, `external_account_key`,
`profile`, `ssl_trusted_certificate`, `ssl_verify`, `state_path`, `accept_terms_of_service`). It ignores
`HTTPS_PROXY`, so issuance stays blocked until the frontend's ACME client is replaced by one that uses the proxy.

## Checked (2026-11-28, throwaway containers)

- `off`: unchanged behaviour on port 3000, nothing on 80/443.
- `files`: HTTPS 200 over HTTP/2, port 80 answers 301 to `https://<host><path>`, HSTS header set, TLS 1.1 refused.
- `acme`: full issuance against Let's Encrypt's test server (Pebble) with a private root: challenge answered on
  port 80, certificate for the configured name served on 443, account and certificate kept in the state directory.
- `packetsafari-ops tls` against a simulated install: refusals (wrong name, wrong key, missing terms acceptance)
  leave the env untouched; enable; status; renewal; rollback when the frontend does not serve the new certificate;
  expiry warning; disable restores the earlier values.
- Not checked: a real Let's Encrypt issuance on a public host, renewal over time, and the command on a real
  installed runtime root (compose restart path).

## Limits

- One host name per install.
- The static shared-SaaS profile has no frontend container (the CDN serves the application), so none of this applies
  there.
- No WAF or rate limiting beyond what the application does itself.
