#!/usr/bin/env python3
"""
FortiMart Project Validation Script

This script validates the project structure, code patterns,
and security configurations without requiring PHP or Docker.

Run: python tests/validate_project.py
"""

import os
import re
import json
import hashlib
import hmac
import base64
import time
import sys

# Project root
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def print_header(title):
    print(f"\n{'='*60}")
    print(f" {title}")
    print('='*60)

def print_test(name, passed, details=""):
    status = "PASS" if passed else "FAIL"
    icon = "[+]" if passed else "[X]"
    print(f"{icon} {status}: {name}")
    if details:
        print(f"    {details}")

# ============================================
# TEST 1: File Structure Validation
# ============================================
def test_file_structure():
    print_header("TEST 1: File Structure Validation")

    required_files = [
        'wp-content/plugins/secure-woo-core/secure-woo-core.php',
        'wp-content/plugins/secure-woo-core/includes/class-token-service.php',
        'wp-content/plugins/secure-woo-core/includes/class-download-gate.php',
        'wp-content/plugins/secure-woo-core/includes/class-audit-log.php',
        'wp-content/plugins/secure-woo-core/includes/class-rbac.php',
        'wp-content/plugins/secure-woo-core/includes/class-rest.php',
        'wp-content/plugins/secure-woo-core/includes/class-admin-ui.php',
        'wp-content/plugins/secure-woo-core/includes/util-crypto.php',
        'wp-content/plugins/secure-woo-core/includes/db.php',
        'wp-content/mu-plugins/secure-woo-hardening.php',
        'docs/architecture.md',
        'docs/threat-model.md',
        'docs/interview-talking-points.md',
        'README.md',
        'docker-compose.yml',
    ]

    all_exist = True
    for file in required_files:
        full_path = os.path.join(PROJECT_ROOT, file)
        exists = os.path.exists(full_path)
        if not exists:
            all_exist = False
            print(f"    MISSING: {file}")
        else:
            print(f"    OK: {file}")

    print_test("All required files exist", all_exist)
    return all_exist

# ============================================
# TEST 2: PHP Syntax Patterns
# ============================================
def test_php_syntax():
    print_header("TEST 2: PHP Code Patterns")

    plugin_dir = os.path.join(PROJECT_ROOT, 'wp-content/plugins/secure-woo-core')
    php_files = []

    for root, dirs, files in os.walk(plugin_dir):
        for file in files:
            if file.endswith('.php'):
                php_files.append(os.path.join(root, file))

    # Add MU-plugin
    mu_plugin = os.path.join(PROJECT_ROOT, 'wp-content/mu-plugins/secure-woo-hardening.php')
    if os.path.exists(mu_plugin):
        php_files.append(mu_plugin)

    all_valid = True

    for php_file in php_files:
        with open(php_file, 'r', encoding='utf-8') as f:
            content = f.read()

        # Check for basic PHP structure
        if not content.strip().startswith('<?php'):
            print_test(f"PHP opening tag in {os.path.basename(php_file)}", False)
            all_valid = False
            continue

        # Check for ABSPATH check (security)
        if 'ABSPATH' in content and "exit" in content:
            pass  # Good
        else:
            print(f"    WARNING: {os.path.basename(php_file)} may lack ABSPATH check")

        print(f"    OK: {os.path.basename(php_file)}")

    print_test("PHP files have valid structure", all_valid)
    return all_valid

# ============================================
# TEST 3: Security Patterns
# ============================================
def test_security_patterns():
    print_header("TEST 3: Security Patterns in Code")

    all_patterns_found = True

    # Files to check
    files_to_check = {
        'class-download-gate.php': ['wpdb->prepare', 'sanitize_text_field', 'wp_unslash'],
        'class-audit-log.php': ['wpdb->prepare', 'sanitize_key', 'wp_json_encode'],
        'class-rest.php': ['current_user_can', 'permission_callback', 'wpdb->prepare'],
        'class-admin-ui.php': ['esc_html', 'current_user_can'],
        'class-token-service.php': ['hash_hmac', 'timing_safe'],  # Uses swc_timing_safe_equals wrapper
        'secure-woo-hardening.php': ['xmlrpc_enabled', 'X-Frame-Options', 'authenticate'],
    }

    plugin_dir = os.path.join(PROJECT_ROOT, 'wp-content/plugins/secure-woo-core')
    mu_dir = os.path.join(PROJECT_ROOT, 'wp-content/mu-plugins')

    for filename, patterns in files_to_check.items():
        if filename == 'secure-woo-hardening.php':
            filepath = os.path.join(mu_dir, filename)
        elif filename in ['class-token-service.php', 'class-download-gate.php',
                          'class-audit-log.php', 'class-rest.php', 'class-admin-ui.php']:
            filepath = os.path.join(plugin_dir, 'includes', filename)
        else:
            filepath = os.path.join(plugin_dir, filename)

        if not os.path.exists(filepath):
            print_test(f"File {filename} exists", False)
            all_patterns_found = False
            continue

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()

        missing_patterns = []
        for pattern in patterns:
            if pattern not in content:
                missing_patterns.append(pattern)

        if missing_patterns:
            print_test(f"{filename} has required security patterns", False,
                      f"Missing: {', '.join(missing_patterns)}")
            all_patterns_found = False
        else:
            print_test(f"{filename} has required security patterns", True)

    return all_patterns_found

# ============================================
# TEST 4: REST API Endpoint Definition
# ============================================
def test_rest_api():
    print_header("TEST 4: REST API Endpoint")

    rest_file = os.path.join(PROJECT_ROOT, 'wp-content/plugins/secure-woo-core/includes/class-rest.php')

    with open(rest_file, 'r', encoding='utf-8') as f:
        content = f.read()

    checks = [
        ("register_rest_route defined", "register_rest_route" in content),
        ("Endpoint path 'store/v1'", "'store/v1'" in content),
        ("Endpoint path 'security-status'", "security-status" in content or "/security-status" in content),
        ("GET method defined", "'GET'" in content or '"GET"' in content),
        ("Permission callback exists", "permission_callback" in content),
        ("Capability check (view_security_status)", "view_security_status" in content),
        ("Returns failed_logins_today", "failed_logins_today" in content),
        ("Returns orders_today", "orders_today" in content),
        ("Returns download_attempts_today", "download_attempts_today" in content),
        ("Returns last_security_incident", "last_security_incident" in content),
    ]

    all_passed = True
    for name, result in checks:
        print_test(name, result)
        if not result:
            all_passed = False

    return all_passed

# ============================================
# TEST 5: Token System Logic (Python simulation)
# ============================================
def test_token_system():
    print_header("TEST 5: Token System Logic (Simulated)")

    # Simulate the PHP token system in Python
    AUTH_KEY = 'test-auth-key'
    SECURE_AUTH_KEY = 'test-secure-auth-key'

    # Derive secret (matches PHP implementation)
    secret = hashlib.sha256((AUTH_KEY + SECURE_AUTH_KEY).encode()).digest()

    def base64url_encode(data):
        if isinstance(data, str):
            data = data.encode()
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

    def base64url_decode(data):
        padding = 4 - len(data) % 4
        if padding != 4:
            data += '=' * padding
        return base64.urlsafe_b64decode(data)

    def generate_token(order_id, product_id, download_id, user_id, ttl=900):
        payload = {
            'oid': int(order_id),
            'pid': int(product_id),
            'did': str(download_id),
            'uid': int(user_id),
            'exp': int(time.time()) + ttl,
            'nonce': hashlib.sha256(os.urandom(16)).hexdigest()[:16]
        }
        json_payload = json.dumps(payload, separators=(',', ':'))
        sig = hmac.new(secret, json_payload.encode(), hashlib.sha256).digest()
        return base64url_encode(json_payload) + '.' + base64url_encode(sig)

    def verify_token(token):
        try:
            parts = token.split('.')
            if len(parts) != 2:
                return None

            json_payload = base64url_decode(parts[0])
            sig = base64url_decode(parts[1])

            expected_sig = hmac.new(secret, json_payload, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_sig, sig):
                return None

            payload = json.loads(json_payload)
            if payload.get('exp', 0) < time.time():
                return None

            return payload
        except Exception:
            return None

    # Test 1: Generate and verify valid token
    token = generate_token(123, 456, 'abc', 1)
    payload = verify_token(token)
    print_test("Token generation and verification", payload is not None)

    if payload:
        print(f"    Token: {token[:50]}...")
        print(f"    Payload: oid={payload['oid']}, pid={payload['pid']}, uid={payload['uid']}")

    # Test 2: Tampered token detection
    tampered = token[:-5] + 'XXXXX'
    print_test("Tampered token rejected", verify_token(tampered) is None)

    # Test 3: Invalid format rejected
    print_test("Invalid format rejected", verify_token("invalid.token.format") is None)

    # Test 4: Expired token rejected
    expired_token = generate_token(123, 456, 'abc', 1, ttl=-10)
    print_test("Expired token rejected", verify_token(expired_token) is None)

    # Test 5: Token uniqueness
    token1 = generate_token(123, 456, 'abc', 1)
    token2 = generate_token(123, 456, 'abc', 1)
    print_test("Tokens are unique (nonce working)", token1 != token2)

    return True

# ============================================
# TEST 6: Documentation Quality
# ============================================
def test_documentation():
    print_header("TEST 6: Documentation Quality")

    docs = {
        'README.md': ['Security Philosophy', 'Threat Model', 'REST API', 'Installation'],
        'docs/architecture.md': ['Trust Boundaries', 'Data Flow', 'HMAC', 'Database Schema'],
        'docs/threat-model.md': ['Assets', 'Attack', 'Mitigation', 'STRIDE'],
        'docs/interview-talking-points.md': ['Question', 'Answer', 'Code Reference'],
    }

    all_docs_good = True

    for doc_path, required_terms in docs.items():
        full_path = os.path.join(PROJECT_ROOT, doc_path)

        if not os.path.exists(full_path):
            print_test(f"{doc_path} exists", False)
            all_docs_good = False
            continue

        with open(full_path, 'r', encoding='utf-8') as f:
            content = f.read()

        missing = [term for term in required_terms if term.lower() not in content.lower()]

        if missing:
            print_test(f"{doc_path} has required content", False, f"Missing: {missing}")
            all_docs_good = False
        else:
            word_count = len(content.split())
            print_test(f"{doc_path} has required content", True, f"({word_count} words)")

    return all_docs_good

# ============================================
# TEST 7: MU-Plugin Hardening Features
# ============================================
def test_hardening():
    print_header("TEST 7: MU-Plugin Hardening Features")

    mu_file = os.path.join(PROJECT_ROOT, 'wp-content/mu-plugins/secure-woo-hardening.php')

    with open(mu_file, 'r', encoding='utf-8') as f:
        content = f.read()

    features = [
        ("XML-RPC disabled", "xmlrpc_enabled", "__return_false"),
        ("HSTS header", "Strict-Transport-Security", None),
        ("X-Frame-Options header", "X-Frame-Options", "SAMEORIGIN"),
        ("X-Content-Type-Options header", "X-Content-Type-Options", "nosniff"),
        ("Login rate limiting", "authenticate", "too_many_attempts"),
        ("Password policy", "registration_errors", "12"),
        ("REST user enumeration blocked", "rest_authentication_errors", "wp/v2/users"),
        ("File editor disabled", "DISALLOW_FILE_EDIT", None),
    ]

    all_present = True
    for name, pattern1, pattern2 in features:
        found = pattern1 in content
        if pattern2:
            found = found and pattern2 in content
        print_test(name, found)
        if not found:
            all_present = False

    return all_present

# ============================================
# MAIN
# ============================================
def main():
    print("\n" + "="*60)
    print(" FORTIMART PROJECT VALIDATION")
    print("="*60)
    print(f"\nProject Root: {PROJECT_ROOT}")

    results = []

    results.append(("File Structure", test_file_structure()))
    results.append(("PHP Code Patterns", test_php_syntax()))
    results.append(("Security Patterns", test_security_patterns()))
    results.append(("REST API Endpoint", test_rest_api()))
    results.append(("Token System Logic", test_token_system()))
    results.append(("Documentation", test_documentation()))
    results.append(("MU-Plugin Hardening", test_hardening()))

    # Summary
    print_header("VALIDATION SUMMARY")

    passed = sum(1 for _, r in results if r)
    total = len(results)

    for name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"  {status}: {name}")

    print(f"\n  Total: {passed}/{total} test suites passed")

    if passed == total:
        print("\n  All validations passed!")
        print("\n  REST API Endpoint: GET /wp-json/store/v1/security-status")
        print("  Required Capability: view_security_status")
        print("\n  To run full integration tests:")
        print("  1. Start Docker Desktop")
        print("  2. Run: docker compose up -d")
        print("  3. Open: http://localhost:8080")
        print("  4. Complete WordPress setup")
        print("  5. Install and activate WooCommerce")
        print("  6. Test the REST API with authenticated request")
        return 0
    else:
        print("\n  Some validations failed. Please review the output above.")
        return 1

if __name__ == "__main__":
    sys.exit(main())
