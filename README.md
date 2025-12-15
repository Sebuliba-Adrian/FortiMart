# FortiMart: Secure Zero-Trust WooCommerce Marketplace

> A security-focused demonstration project implementing zero-trust download controls, role-based access control, and enterprise-grade audit logging for WordPress + WooCommerce.

**This was built as a security-focused demonstration project, not a full SaaS.** It showcases secure architecture decisions, defense-in-depth principles, and production-quality code patterns that can be discussed in technical interviews.

---

## Table of Contents

- [Security Philosophy](#security-philosophy)
- [Key Features](#key-features)
- [Architecture Overview](#architecture-overview)
- [Threat Model Summary](#threat-model-summary)
- [Installation](#installation)
- [API Reference](#api-reference)
- [Security Decisions](#security-decisions)
- [Trade-offs](#trade-offs)
- [What Was NOT Built (Intentionally)](#what-was-not-built-intentionally)
- [Future Improvements](#future-improvements)
- [Project Structure](#project-structure)
- [License](#license)

---

## Security Philosophy

This project follows zero-trust security principles:

| Principle | Implementation |
|-----------|----------------|
| **Never trust, always verify** | Every download request requires cryptographic proof of authorization |
| **Least privilege** | Custom roles grant only necessary capabilities |
| **Defense in depth** | Multiple independent security layers (MU-plugin + main plugin) |
| **Fail secure** | Any validation failure blocks access |
| **Audit everything** | Security-relevant events are logged immutably |
| **Assume breach** | Role separation limits blast radius of compromised accounts |

---

## Key Features

### Zero-Trust Download Tokens
- HMAC-SHA256 signed tokens with 15-minute expiration
- One-time use enforcement via database tracking
- User and order binding prevents unauthorized access
- Defeats URL sharing, hotlinking, and replay attacks

### Role-Based Access Control (RBAC)
- Custom `security_admin` and `auditor` roles
- Granular capabilities: `view_audit_log`, `manage_security_settings`, `view_security_status`
- Separation of duties between administrators

### Immutable Audit Logging
- Failed login attempts with IP and username
- Role changes for privilege tracking
- All download attempts (success and failure)
- Order refunds for financial audit trail

### Security Hardening (MU-Plugin)
- XML-RPC disabled (prevents amplification attacks)
- Security headers (HSTS, CSP, X-Frame-Options)
- Login rate limiting (5 attempts per 15 minutes)
- Password policy (12+ character minimum)
- REST API user enumeration blocked

### Security Telemetry API
- Protected REST endpoint: `/wp-json/store/v1/security-status`
- Returns aggregate metrics (no PII exposure)
- Requires `view_security_status` capability

---

## Architecture Overview

```
                                   FORTIMART ARCHITECTURE
+──────────────────────────────────────────────────────────────────────────────+
│                              CLIENT BROWSER                                   │
+──────────────────────────────────────────────────────────────────────────────+
                                       │
                                       ▼
+──────────────────────────────────────────────────────────────────────────────+
│                            WORDPRESS CORE                                     │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │                MU-PLUGIN: secure-woo-hardening                         │  │
│  │  • XML-RPC disabled          • Security headers                        │  │
│  │  • Login rate limiting       • Password policy                         │  │
│  │  • User enumeration blocked  • File editor disabled                    │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                       │                                       │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │                         WOOCOMMERCE                                    │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                       │                                       │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │                   PLUGIN: secure-woo-core                              │  │
│  │  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐        │  │
│  │  │ Token Service   │  │ Download Gate   │  │ Audit Logger    │        │  │
│  │  │ (HMAC signing)  │  │ (Validation)    │  │ (Immutable)     │        │  │
│  │  └─────────────────┘  └─────────────────┘  └─────────────────┘        │  │
│  │  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐        │  │
│  │  │ RBAC Manager    │  │ REST API        │  │ Admin UI        │        │  │
│  │  │ (Capabilities)  │  │ (Telemetry)     │  │ (Log Viewer)    │        │  │
│  │  └─────────────────┘  └─────────────────┘  └─────────────────┘        │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
+──────────────────────────────────────────────────────────────────────────────+
                       │                               │
                       ▼                               ▼
           ┌───────────────────┐           ┌───────────────────┐
           │      MYSQL        │           │    FILESYSTEM     │
           │ • swc_audit_log   │           │ • Digital products│
           │ • swc_tokens      │           │ • Protected files │
           │ • wp_users        │           └───────────────────┘
           │ • wc_orders       │
           └───────────────────┘
```

---

## Threat Model Summary

| Threat | Risk | Mitigation |
|--------|------|------------|
| **Credential Stuffing** | High | Rate limiting (5 attempts/15 min), strong password policy, audit logging |
| **Download URL Sharing** | High | Signed tokens, 15-min expiry, one-time use, user binding |
| **Admin Compromise** | Critical | Role separation, capability-based access, audit logging |
| **SQL Injection** | Critical | Prepared statements (`$wpdb->prepare()`), type casting |
| **XSS** | High | Output escaping (`esc_html()`), security headers |
| **Privilege Escalation** | Critical | Custom capabilities, explicit `current_user_can()` checks |
| **Token Forgery** | Critical | HMAC-SHA256, timing-safe comparison, secret derivation |

See [docs/threat-model.md](docs/threat-model.md) for the complete threat model with STRIDE analysis.

---

## Installation

### Prerequisites
- WordPress 6.0+
- WooCommerce 7.0+
- PHP 8.0+
- MySQL 5.7+ or MariaDB 10.3+

### Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/fortimart/fortimart.git
   cd fortimart
   ```

2. **Copy environment file**
   ```bash
   cp .env.example .env
   # Edit .env with your database credentials
   ```

3. **Start Docker environment**
   ```bash
   docker-compose up -d
   ```

4. **Install WordPress & WooCommerce**
   - Navigate to `http://localhost:8080`
   - Complete WordPress installation
   - Install and activate WooCommerce

5. **Activate the security plugin**
   - Go to Plugins → Activate "Secure Woo Core"
   - The MU-plugin loads automatically

6. **Assign security roles**
   - Create users with `security_admin` or `auditor` roles
   - These roles can access the audit log and security status

### Verification

```bash
# Check security headers
curl -I http://localhost:8080

# Expected headers:
# X-Content-Type-Options: nosniff
# X-Frame-Options: SAMEORIGIN
# Referrer-Policy: strict-origin-when-cross-origin
```

---

## API Reference

### Security Status Endpoint

```
GET /wp-json/store/v1/security-status
```

**Authorization:** Requires `view_security_status` capability (admin, security_admin, or auditor)

**Response:**
```json
{
  "failed_logins_today": 5,
  "orders_today": 12,
  "download_attempts_today": 8,
  "last_security_incident": "2024-01-15T14:30:00Z"
}
```

**Security Notes:**
- Returns only aggregate counts, never PII
- Protected by capability check, not just authentication
- Read-only endpoint (no write operations)

---

## Security Decisions

### Why HMAC Instead of JWT?

| Factor | HMAC | JWT |
|--------|------|-----|
| Complexity | Minimal | Higher (header, claims, algorithms) |
| Dependencies | None (PHP built-in) | Requires library |
| Attack surface | Smaller | Algorithm confusion possible |
| Auditability | ~40 lines of code | Complex verification |

**Decision:** HMAC provides equivalent security with simpler, more auditable code.

### Why 15-Minute Token TTL?

- **Long enough:** Customer can click download after page loads
- **Short enough:** Limits exposure window if token leaks
- **Trade-off:** Expired tokens require page refresh (acceptable UX)

### Why One-Time Use Tokens?

- Prevents sharing: Second use fails even within TTL
- Prevents replay: Captured tokens cannot be reused
- Database overhead: Acceptable for security benefit

### Why MU-Plugin for Hardening?

- **Cannot be disabled:** Admin UI doesn't show deactivation option
- **Loads first:** Security enforced before other plugins
- **Survives updates:** Not affected by plugin folder changes

### Why Custom Roles Instead of WordPress Defaults?

| Default Role | Problem |
|--------------|---------|
| Administrator | Too powerful for audit-only tasks |
| Editor | Lacks security visibility |
| Author | No relevant capabilities |

**Solution:** `security_admin` and `auditor` roles with precise capability grants.

---

## Trade-offs

| Decision | Benefit | Cost |
|----------|---------|------|
| Short token TTL | Limits exposure | UX friction on slow connections |
| 12-char password minimum | Raises brute-force bar | May reduce conversion |
| Rate limiting (5/15min) | Stops credential stuffing | Could lock out forgetful users |
| One-time tokens | Defeats replay attacks | Database writes per download |
| Admin-only telemetry | Protects metrics | Limits external monitoring |

---

## What Was NOT Built (Intentionally)

These features were explicitly scoped out for an overnight build:

| Feature | Reason |
|---------|--------|
| **Two-Factor Authentication** | Requires TOTP library, backup codes, recovery flow |
| **CAPTCHA** | Adds external dependency (reCAPTCHA), UX friction |
| **IP Allowlisting** | Requires configuration UI, network knowledge |
| **SIEM Integration** | Needs log shipping infrastructure, format decisions |
| **WAF Rules** | Hosting-dependent (Cloudflare, ModSecurity, etc.) |
| **SSO/SAML** | Enterprise feature requiring identity provider |
| **Automated Penetration Testing** | Security testing is manual for this demo |

These are documented as [Future Improvements](#future-improvements).

---

## Future Improvements

### High Priority
1. **Two-Factor Authentication** - TOTP for admin and security_admin roles
2. **IP Allowlisting** - Restrict wp-admin to known IP ranges
3. **Enhanced Rate Limiting** - Redis-backed for multi-server deployments

### Medium Priority
4. **SIEM Integration** - Stream audit logs to Elasticsearch/Splunk
5. **Alerting** - Email/Slack notifications for anomalous patterns
6. **Token Refresh** - Automatic token renewal for long downloads

### Low Priority
7. **Headless Mode** - REST API for decoupled frontends
8. **Geographic Restrictions** - GeoIP-based access controls
9. **Device Fingerprinting** - Additional download binding

---

## Project Structure

```
fortimart/
├── docker-compose.yml              # Local development environment
├── .env.example                    # Environment template
├── README.md                       # This file
├── docs/
│   ├── architecture.md             # System design and data flow
│   ├── threat-model.md             # Security analysis (STRIDE)
│   └── interview-talking-points.md # Interview preparation
├── wp-content/
│   ├── mu-plugins/
│   │   └── secure-woo-hardening.php   # Always-on security baseline
│   ├── plugins/
│   │   └── secure-woo-core/           # Main security plugin
│   │       ├── secure-woo-core.php    # Plugin bootstrap
│   │       └── includes/
│   │           ├── util-crypto.php        # Crypto utilities
│   │           ├── db.php                 # Database schema
│   │           ├── class-token-service.php    # HMAC tokens
│   │           ├── class-download-gate.php    # Access control
│   │           ├── class-audit-log.php        # Event logging
│   │           ├── class-rbac.php             # Role management
│   │           ├── class-rest.php             # Telemetry API
│   │           └── class-admin-ui.php         # Log viewer
│   └── themes/
│       └── fortimart-zero/            # Minimal secure theme
```

---

## Testing the Security Features

### Test Rate Limiting
```bash
# Attempt 6 failed logins
for i in {1..6}; do
  curl -X POST http://localhost:8080/wp-login.php \
    -d "log=admin&pwd=wrongpassword"
done
# 6th attempt should return "Too many failed login attempts"
```

### Test Token Expiration
1. Purchase a digital product
2. Copy the download link
3. Wait 16 minutes
4. Click the link
5. Expected: "Invalid or expired download token"

### Test Token One-Time Use
1. Purchase a digital product
2. Click download link (succeeds)
3. Click same link again (or paste URL)
4. Expected: "Invalid or expired download token"

---

## Interview Discussion Points

This project demonstrates:

1. **Security-first architecture** - Zero-trust principles applied to e-commerce
2. **Defense in depth** - Multiple independent security layers
3. **OWASP awareness** - Mitigations for injection, XSS, broken access control
4. **Compliance foundations** - Audit logging for GDPR/SOC 2
5. **Trade-off reasoning** - Security vs. usability decisions
6. **Production patterns** - Dependency injection, single responsibility, prepared statements

See [docs/interview-talking-points.md](docs/interview-talking-points.md) for detailed Q&A preparation.

---

## License

This project is licensed under GPL-2.0-or-later, consistent with WordPress licensing requirements.

---

## Acknowledgments

Built as a security-focused portfolio project demonstrating enterprise security patterns in the WordPress ecosystem. Not affiliated with WordPress, WooCommerce, or Automattic.
