# Threat Model

## Document Purpose

This threat model identifies assets, threat actors, attack vectors, and mitigations for the FortiMart secure digital marketplace. It follows a structured approach inspired by STRIDE and OWASP methodologies, adapted for a WordPress/WooCommerce context.

---

## 1. Assets Under Protection

| Asset | Sensitivity | Impact if Compromised |
|-------|-------------|----------------------|
| **Digital product files** | High | Revenue loss, piracy, reputational damage |
| **Customer PII** (email, address) | High | GDPR violations, identity theft, legal liability |
| **Order/payment data** | High | Financial fraud, chargebacks, compliance violations |
| **User credentials** | High | Account takeover, privilege escalation |
| **Admin accounts** | Critical | Full system compromise, data exfiltration |
| **Audit logs** | Medium | Loss of forensic capability, compliance gaps |
| **Token signing secret** | Critical | Token forgery, complete download bypass |
| **Session cookies** | High | Session hijacking, impersonation |

---

## 2. Threat Actors

| Actor | Motivation | Capability | Likelihood |
|-------|------------|------------|------------|
| **Opportunistic attacker** | Financial gain, mischief | Low-medium (automated tools) | High |
| **Credential stuffer** | Account takeover | Medium (botnets, leaked databases) | High |
| **Malicious customer** | Free downloads, piracy | Low (social engineering, URL sharing) | Medium |
| **Competitor** | Business disruption | Medium (targeted attacks) | Low |
| **Disgruntled insider** | Revenge, financial gain | High (legitimate access) | Low |
| **Compromised admin** | Varies (coercion, bribery) | Critical (full access) | Low |
| **Nation-state actor** | Espionage | Very high | Very low |

---

## 3. Attack Vectors and Mitigations

### 3.1 Authentication Attacks

#### Credential Stuffing

**Attack:** Automated login attempts using credentials from data breaches.

**Risk:** High - Prevalent attack; WordPress login is publicly accessible.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Rate limiting | 5 attempts per IP+username per 15 min | High |
| Strong password policy | 12+ character minimum | Medium |
| Failed login logging | Audit log with IP and username | Detection |
| Account lockout | Via rate limiting (transient-based) | High |

**Residual Risk:** Distributed attacks from many IPs. Consider CAPTCHA or 2FA for future.

#### Brute Force on Admin

**Attack:** Targeted password guessing against admin accounts.

**Risk:** Critical if successful.

**Mitigations:**
- Same rate limiting as above
- Admin accounts should use strong, unique passwords
- Future: IP allowlisting, 2FA

**Trade-off:** Strict rate limiting can lock out legitimate users who forget passwords.

---

### 3.2 Session/Token Attacks

#### Download URL Sharing (Hot-linking)

**Attack:** Customer shares download URL on public forum; anyone can download.

**Risk:** High - Common piracy vector.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Signed tokens | HMAC-SHA256 with server secret | Critical |
| Short TTL | 15-minute expiration | High |
| One-time use | Token hash marked as used in DB | Critical |
| User binding | Token contains user_id, verified at download | High |
| Order binding | Token contains order_id, verified against user | High |

**Attack Path Blocked:**
```
Shared URL → Token expired OR already used OR user mismatch → Access denied
```

**Residual Risk:** User could share within 15-minute window before token is consumed. Mitigated by one-time use.

#### Token Replay

**Attack:** Attacker intercepts token and replays it.

**Risk:** Medium (requires MITM or token leak).

**Mitigations:**
- HTTPS enforced (HSTS header)
- One-time token consumption
- Token bound to user session (must be logged in as correct user)

#### Token Forgery

**Attack:** Attacker crafts valid token without legitimate purchase.

**Risk:** Critical if possible.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| HMAC signing | SHA-256 with derived secret | Critical |
| Secret derivation | `hash('sha256', AUTH_KEY . SECURE_AUTH_KEY)` | High |
| Timing-safe comparison | `hash_equals()` prevents timing attacks | High |
| Nonce in payload | Random per-token, prevents prediction | Medium |

**Residual Risk:** If `wp-config.php` secrets are leaked, tokens can be forged. Protect server access.

---

### 3.3 Authorization Attacks

#### Privilege Escalation

**Attack:** Customer or low-privilege user gains admin capabilities.

**Risk:** Critical.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Custom capabilities | `view_audit_log`, `manage_security_settings`, `view_security_status` | High |
| Explicit checks | `current_user_can()` in all sensitive paths | Critical |
| Role separation | `security_admin` vs `auditor` vs `administrator` | Medium |
| Role change logging | Audit log captures all `set_user_role` events | Detection |

**Code Example (REST endpoint):**
```php
'permission_callback' => function() {
    return current_user_can('view_security_status');
}
```

#### Horizontal Privilege Escalation

**Attack:** Customer A accesses Customer B's downloads.

**Risk:** High.

**Mitigations:**
- Token contains `user_id`
- Download gate verifies `get_current_user_id() === payload['uid']`
- Order ownership verified: `$order->get_user_id() === payload['uid']`

---

### 3.4 Injection Attacks

#### SQL Injection

**Attack:** Malicious input executed as SQL.

**Risk:** Critical.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Prepared statements | `$wpdb->prepare()` for all queries | Critical |
| Type casting | `(int)` for numeric IDs | High |
| Input sanitization | `sanitize_key()`, `sanitize_text_field()` | Medium |

**Example (safe query):**
```php
$wpdb->prepare("SELECT * FROM {$table} WHERE token_hash = %s", $hash)
```

#### Cross-Site Scripting (XSS)

**Attack:** Malicious script injected into admin pages.

**Risk:** High in admin context.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Output escaping | `esc_html()` for all dynamic output | Critical |
| Content-Type header | `X-Content-Type-Options: nosniff` | Medium |

**Example (audit log display):**
```php
echo esc_html($row->event_type);
echo esc_html($row->ip_addr);
```

---

### 3.5 Infrastructure Attacks

#### XML-RPC Abuse

**Attack:** Amplification attacks, brute force via `xmlrpc.php`.

**Risk:** Medium.

**Mitigation:** XML-RPC disabled via `add_filter('xmlrpc_enabled', '__return_false')`.

#### Clickjacking

**Attack:** Admin page embedded in malicious iframe.

**Risk:** Medium.

**Mitigation:** `X-Frame-Options: SAMEORIGIN` header.

#### MIME Sniffing

**Attack:** Browser interprets file as different type, enabling XSS.

**Risk:** Low-medium.

**Mitigation:** `X-Content-Type-Options: nosniff` header.

---

### 3.6 Data Leakage

#### REST API Information Disclosure

**Attack:** Unauthenticated access to sensitive data via REST.

**Risk:** Medium.

**Mitigations:**
- REST endpoint requires `view_security_status` capability
- Endpoint returns only aggregate counts, not PII
- No customer names, emails, or order details exposed

**Data Returned:**
```json
{
  "failed_logins_today": 5,
  "orders_today": 12,
  "download_attempts_today": 8,
  "last_security_incident": "2024-01-15 14:30:00"
}
```

#### Audit Log Exposure

**Attack:** Unauthorized access to audit logs reveals attack patterns or PII.

**Risk:** Medium.

**Mitigations:**
- Admin UI requires `view_audit_log` capability
- Logs contain IP addresses (consider GDPR implications)
- Username logged for failed logins (necessary for security)

---

### 3.7 Insider Threats

#### Malicious Admin

**Attack:** Admin exfiltrates data, creates backdoors, or sabotages system.

**Risk:** High impact, low probability.

**Mitigations:**
| Control | Implementation | Effectiveness |
|---------|----------------|---------------|
| Role separation | `security_admin` cannot modify plugins | Medium |
| Audit logging | All role changes logged | Detection |
| Immutable logs | No DELETE capability in audit log code | Medium |

**Residual Risk:** Admin with database access can modify logs directly. Requires external log shipping for full protection.

#### Auditor Privilege Abuse

**Attack:** Auditor role used for reconnaissance.

**Risk:** Low.

**Mitigations:**
- Auditor has read-only access to logs
- Cannot modify settings or access sensitive areas
- Activity is itself logged

---

## 4. STRIDE Analysis Summary

| Category | Threat | Primary Mitigation |
|----------|--------|-------------------|
| **Spoofing** | Token forgery, credential theft | HMAC signing, strong passwords, rate limiting |
| **Tampering** | SQL injection, log modification | Prepared statements, append-only log design |
| **Repudiation** | Denying download abuse | Immutable audit logs with timestamps |
| **Information Disclosure** | PII leak, token exposure | HTTPS, capability checks, aggregate-only REST |
| **Denial of Service** | Login lockout abuse | 15-min lockout window, per-IP+username scoping |
| **Elevation of Privilege** | Customer to admin | Capability checks, role separation, logging |

---

## 5. Risk Matrix

| Risk | Likelihood | Impact | Severity | Status |
|------|------------|--------|----------|--------|
| Credential stuffing | High | High | **Critical** | Mitigated |
| Download URL sharing | High | High | **Critical** | Mitigated |
| SQL injection | Low | Critical | **High** | Mitigated |
| XSS in admin | Low | High | **Medium** | Mitigated |
| Token forgery | Very Low | Critical | **Medium** | Mitigated |
| Admin compromise | Low | Critical | **High** | Partially mitigated |
| Insider data theft | Low | High | **Medium** | Detection only |

---

## 6. Accepted Risks and Trade-offs

| Risk | Rationale for Acceptance |
|------|-------------------------|
| No 2FA | Out of scope for overnight build; documented as future enhancement |
| No CAPTCHA | Adds friction; rate limiting provides adequate protection for demo |
| Logs contain IPs | Necessary for security; GDPR compliance requires retention policy |
| 15-min token window | Usability trade-off; one-time use mitigates sharing risk |
| Transient-based rate limiting | Works for single-server; Redis needed for scale |

---

## 7. Compliance Considerations

### GDPR Relevance

| Requirement | Implementation |
|-------------|----------------|
| Lawful basis for processing | Audit logs: legitimate interest (security) |
| Data minimization | Logs contain minimal PII (IP, username for failures) |
| Right to erasure | Retention policy needed; security logs may be exempt |
| Breach notification | Audit logs enable incident detection |

### SOC 2 Alignment

| Trust Principle | Control |
|-----------------|---------|
| Security | Rate limiting, signed tokens, capability checks |
| Availability | Fail-secure design (denies on error) |
| Confidentiality | RBAC, REST permission checks |
| Processing Integrity | Immutable audit logs |

---

## 8. Recommendations for Production

1. **Implement 2FA** for all admin and security_admin accounts
2. **Add IP allowlisting** for wp-admin access
3. **Ship logs externally** to prevent tampering (SIEM integration)
4. **Implement CAPTCHA** after N failed logins
5. **Add CSP header** for additional XSS protection
6. **Conduct penetration testing** before production launch
7. **Establish log retention policy** (e.g., 90 days hot, 1 year cold)
8. **Add monitoring alerts** for anomalous login patterns
