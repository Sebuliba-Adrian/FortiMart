# System Architecture

## Executive Summary

FortiMart is a security-hardened WordPress + WooCommerce digital marketplace implementing zero-trust download controls, role-based access control (RBAC), immutable audit logging, and real-time security observability.

This architecture prioritizes **defense-in-depth**: multiple independent security layers ensure that the compromise of any single component does not grant unrestricted access to protected assets.

---

## Architectural Principles

| Principle | Implementation |
|-----------|----------------|
| **Zero Trust** | Every download request must present a cryptographically signed, time-bound, single-use token |
| **Least Privilege** | Custom roles with granular capabilities; no role has more access than required |
| **Defense in Depth** | MU-plugin enforces baseline hardening even if main plugin is disabled |
| **Fail Secure** | Token validation failures block access; missing WooCommerce blocks downloads entirely |
| **Auditability** | All security-relevant events are logged immutably with context |
| **Separation of Concerns** | Security logic isolated from WooCommerce core via hooks |

---

## Component Overview

```
+-------------------------------------------------------------------+
|                        CLIENT BROWSER                             |
+-------------------------------------------------------------------+
                              |
                              v
+-------------------------------------------------------------------+
|                      WORDPRESS CORE                               |
|  +-------------------------------------------------------------+  |
|  |              MU-PLUGIN: secure-woo-hardening               |  |
|  |  - XML-RPC disabled        - Security headers              |  |
|  |  - Login rate limiting     - Password policy enforcement   |  |
|  +-------------------------------------------------------------+  |
|                              |                                    |
|  +-------------------------------------------------------------+  |
|  |                    WOOCOMMERCE                              |  |
|  +-------------------------------------------------------------+  |
|                              |                                    |
|  +-------------------------------------------------------------+  |
|  |              PLUGIN: secure-woo-core                        |  |
|  |  +-------------------+  +-------------------+               |  |
|  |  | Token Service     |  | Download Gate     |               |  |
|  |  | (HMAC signing)    |  | (Token validation)|               |  |
|  |  +-------------------+  +-------------------+               |  |
|  |  +-------------------+  +-------------------+               |  |
|  |  | RBAC Manager      |  | Audit Logger      |               |  |
|  |  | (Roles & caps)    |  | (Immutable logs)  |               |  |
|  |  +-------------------+  +-------------------+               |  |
|  |  +-------------------+  +-------------------+               |  |
|  |  | REST API          |  | Admin UI          |               |  |
|  |  | (Telemetry)       |  | (Log viewer)      |               |  |
|  |  +-------------------+  +-------------------+               |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
                              |
              +---------------+---------------+
              v                               v
+-------------------------+     +-------------------------+
|       MYSQL             |     |      FILESYSTEM         |
|  - wp_swc_audit_log     |     |  - Digital products     |
|  - wp_swc_download_tokens|    |  - Protected downloads  |
|  - wp_users             |     +-------------------------+
|  - wp_wc_orders         |
+-------------------------+
```

---

## Component Details

### 1. MU-Plugin: `secure-woo-hardening.php`

**Purpose:** Enforce baseline security that cannot be disabled via the plugin admin.

**Location:** `wp-content/mu-plugins/secure-woo-hardening.php`

**Why MU-Plugin?**
- Loads before regular plugins
- Cannot be deactivated via admin UI
- Ensures hardening persists even if main plugin is disabled
- Reduces attack surface during maintenance windows

**Capabilities:**
| Feature | Rationale |
|---------|-----------|
| XML-RPC disabled | Eliminates amplification attacks and brute-force vector |
| Security headers (HSTS, X-Frame-Options, etc.) | Mitigates clickjacking, MIME-sniffing, referrer leakage |
| Login rate limiting (5 attempts/15 min) | Stops credential stuffing at network edge |
| Password policy (12+ chars) | Raises bar for brute-force success |

### 2. Plugin: `secure-woo-core`

**Purpose:** Implement zero-trust download controls and security observability.

**Location:** `wp-content/plugins/secure-woo-core/`

#### File Structure and Responsibilities

```
secure-woo-core/
├── secure-woo-core.php      # Plugin bootstrap, dependency injection
├── includes/
│   ├── util-crypto.php      # Base64URL encoding, timing-safe comparison
│   ├── db.php               # Database schema (audit log, token hashes)
│   ├── class-token-service.php   # HMAC token generation and verification
│   ├── class-download-gate.php   # Download URL filtering, token validation
│   ├── class-audit-log.php       # Event logging, log retrieval
│   ├── class-rbac.php            # Role and capability management
│   ├── class-rest.php            # REST API for security telemetry
│   └── class-admin-ui.php        # Audit log viewer in wp-admin
```

**Why Modular?**
- Each class has single responsibility
- Testable in isolation
- Dependencies are explicit (injected via constructor)
- Security logic is auditable file-by-file

---

## Data Flow: Download Request

```
1. Customer purchases digital product
   └─> WooCommerce creates order with download permissions

2. Customer views order confirmation / My Account
   └─> Plugin intercepts download URL via `woocommerce_get_item_download_url`
   └─> Token Service generates signed token:
       - Payload: order_id, product_id, download_id, user_id, expiry, nonce
       - Signature: HMAC-SHA256(payload, derived_secret)
   └─> Token hash stored in `wp_swc_download_tokens`
   └─> Modified URL: /?swc_download=1&token=<signed_token>

3. Customer clicks download link
   └─> Download Gate intercepts request on `init` hook
   └─> Token verified:
       ├─ Signature valid (timing-safe comparison)
       ├─ Not expired (exp > now)
       ├─ Not already used (token_hash lookup)
       └─ User matches (current_user_id == payload.uid)
   └─> Token marked as used (prevents replay)
   └─> Audit log records outcome
   └─> WC_Download_Handler streams file

4. If validation fails at any step:
   └─> Audit log records denial with reason
   └─> User sees "Invalid or expired download token"
   └─> No file access granted
```

---

## Trust Boundaries

| Boundary | Description | Controls |
|----------|-------------|----------|
| **Public Internet → WordPress** | Untrusted traffic | Rate limiting, HTTPS, security headers |
| **Unauthenticated → Authenticated** | Session establishment | Strong passwords, login throttling |
| **Customer → Admin** | Privilege elevation | Capability checks, RBAC |
| **WordPress → Database** | Data persistence | Prepared statements, schema constraints |
| **WordPress → Filesystem** | Download delivery | Token validation, WooCommerce permissions |
| **Admin → REST API** | Telemetry access | `view_security_status` capability required |

---

## Database Schema

### `wp_swc_audit_log`

| Column | Type | Purpose |
|--------|------|---------|
| id | BIGINT (PK) | Immutable log sequence |
| event_type | VARCHAR(64) | Event classifier (login_failed, download_denied, etc.) |
| user_id | BIGINT | Associated user (0 for anonymous) |
| ip_addr | VARCHAR(45) | Client IP (IPv4/IPv6) |
| context | LONGTEXT | JSON payload with event-specific data |
| created_at | DATETIME | UTC timestamp (auto-set) |

**Indexes:** `event_type`, `created_at` (for efficient querying)

### `wp_swc_download_tokens`

| Column | Type | Purpose |
|--------|------|---------|
| id | BIGINT (PK) | Token record ID |
| token_hash | CHAR(64) | SHA-256 of token (never store plaintext) |
| expires_at | DATETIME | Token expiration (UTC) |
| used_at | DATETIME | Consumption timestamp (NULL if unused) |

**Indexes:** `token_hash` (UNIQUE), `expires_at`

---

## Security Design Decisions

### Why HMAC over JWT?

| Factor | HMAC | JWT |
|--------|------|-----|
| Complexity | Minimal | Higher (header, claims, multiple algorithms) |
| Library dependencies | None (PHP built-in) | Requires JWT library |
| Attack surface | Smaller | Algorithm confusion attacks possible |
| Auditability | Easy to review | More complex verification logic |
| Performance | Fast | Slightly slower (base64 decoding of 3 parts) |

**Decision:** HMAC provides equivalent security guarantees for this use case with simpler, more auditable code.

### Why 15-minute Token TTL?

- **Usability:** Long enough for customer to click download after page load
- **Security:** Short enough to limit window if token is leaked
- **Trade-off:** If customer waits >15 min, they can refresh order page for new token

### Why One-Time Use Tokens?

- Prevents hot-linking (sharing URLs on forums)
- Prevents replay attacks
- Each click generates fresh token from order page
- Token hash stored in DB, marked used on first consumption

---

## Scalability Considerations

| Concern | Current Approach | Enterprise Enhancement |
|---------|------------------|----------------------|
| Token table growth | Tokens expire after 15 min | Add cron job to purge expired tokens daily |
| Audit log size | Indexed by date | Partition by month, archive to cold storage |
| Rate limiting | Transients (ephemeral) | Redis for distributed rate limiting |
| Multi-server | Single WordPress instance | Sticky sessions or external token store |

---

## Integration Points

### WooCommerce Hooks Used

| Hook | Purpose |
|------|---------|
| `woocommerce_get_item_download_url` | Replace download URL with token gate |
| `woocommerce_order_refunded` | Log refund events for audit |

### WordPress Hooks Used

| Hook | Purpose |
|------|---------|
| `wp_login_failed` | Log failed login attempts |
| `set_user_role` | Log role changes |
| `authenticate` | Rate limit login attempts |
| `registration_errors` | Enforce password policy |
| `send_headers` | Add security headers |
| `rest_api_init` | Register telemetry endpoint |

---

## Future Architecture Enhancements

1. **2FA Integration:** Require TOTP for admin and security_admin roles
2. **WAF Integration:** Export logs to ModSecurity or Cloudflare
3. **SIEM Pipeline:** Stream audit logs to Elasticsearch/Splunk
4. **Headless Mode:** Expose token generation via authenticated API for decoupled frontends
5. **IP Allowlisting:** Restrict admin access to known IP ranges
