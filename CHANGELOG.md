# Certimate DNS v0.4.42

- Merge Certimate [v0.4.42 and subsequent main fixes](https://github.com/certimate-go/certimate/commit/b8890032e91bcc69a0bcb62d097d9e3fe43f9e52). New ACME applications default to P-384. The update adds AnyNS and Bitiful, SSH host key checks and separate TLS checks for certificate and key downloads. It also fixes FTP/SSH remote paths and Alibaba Cloud WAF CNAME certificate replacement. Existing inventory references and Google Trust Services project settings remain supported.
- Align commercial order drafts and MCP `cert_order_manage` with [DNSMgr #604](https://github.com/netcccyun/dnsmgr/commit/e10581732cf6df4551dd7d2b8bb89225363ab239). Prefer RSA-3072 and ECDSA P-384 where available. Alibaba Cloud also accepts RSA-4096. Edits preserve existing compatible choices.
- Add [Dynadot](https://github.com/netcccyun/dnsmgr/commit/24c9e1af7c0950a8d225666fcae5c0748397882a) as the 23rd DNS management driver. API3 management requires only an API key. ACME DNS-01 also requires the REST v2 secret. The driver serializes updates per zone and preserves mail forwarding and other unmanaged records. Identical copies can be edited or deleted individually. All records in a zone share the same TTL.

# Certimate DNS v0.4.41

- Edit a DDNS binding in the console to rename its A or AAAA record within the same DNS zone, or select another reported interface. Certimate verifies the provider change and keeps the binding attached to the renamed record.

# Certimate DNS v0.4.40

- Fix administrator password changes that returned `Invalid request body.` for valid JSON over HTTP. The identity API now handles requests whose final body bytes arrive together with the end-of-stream signal.

# Certimate DNS v0.4.39

- Manage DDNS nodes, view interface addresses and bind existing A and AAAA records from the DNS console.
- Report from Linux x64 and Windows x64 with the one-shot Rust agent. Each node holds its own reporting token. Certimate manages DNS credentials and verifies provider updates.
- Download agent ZIPs alongside the server archives and verify them with `checksums.txt`.

Earlier upstream changes are available in the [Certimate release history](https://github.com/certimate-go/certimate/releases).
