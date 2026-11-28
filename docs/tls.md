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

## Settings

Always, for a TLS install:

```
PACKETSAFARI_TLS_HTTP_PUBLISH=80
PACKETSAFARI_TLS_HTTPS_PUBLISH=443
PACKETSAFARI_FRONTEND_PUBLISH=127.0.0.1:3000
PACKETSAFARI_BACKEND_PUBLISH=127.0.0.1:8080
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

## Checked (2026-11-28, throwaway containers)

- `off`: unchanged behaviour on port 3000, nothing on 80/443.
- `files`: HTTPS 200 over HTTP/2, port 80 answers 301 to `https://<host><path>`, HSTS header set, TLS 1.1 refused.
- `acme`: full issuance against Let's Encrypt's test server (Pebble) with a private root: challenge answered on
  port 80, certificate for the configured name served on 443, account and certificate kept in the state directory.
- Not checked: a real Let's Encrypt issuance on a public host, renewal over time, and the setup wizard
  (it does not ask for these settings yet; set them in the runtime env file).

## Limits

- One host name per install.
- The static shared-SaaS profile has no frontend container (the CDN serves the application), so none of this applies
  there.
- No WAF or rate limiting beyond what the application does itself.
