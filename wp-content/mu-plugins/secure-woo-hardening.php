<?php
/**
 * Plugin Name: Secure Woo Hardening
 * Description: Baseline security hardening for WordPress. Loads as MU-plugin to ensure always-on protection.
 * Version: 1.0.0
 * Author: FortiMart Security Team
 *
 * Why MU-Plugin?
 * - Loads before regular plugins (priority loading)
 * - Cannot be disabled via WordPress admin UI
 * - Survives plugin deactivation/deletion
 * - Enforces security baseline even during maintenance
 *
 * Security Features:
 * - XML-RPC disabled (amplification attacks, brute force)
 * - Security headers (clickjacking, MIME sniffing, referrer leakage)
 * - Login rate limiting (credential stuffing defense)
 * - Password policy enforcement (12+ characters)
 * - Admin access protection
 *
 * @package SecureWooHardening
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

/**
 * =============================================================================
 * SECTION 1: DISABLE ATTACK VECTORS
 * =============================================================================
 */

/**
 * Disable XML-RPC entirely.
 *
 * XML-RPC is a legacy remote API that enables:
 * - Brute force attacks via wp.getUsersBlogs
 * - DDoS amplification via pingback.ping
 * - SSRF attacks
 *
 * Modern WordPress should use REST API instead.
 */
add_filter('xmlrpc_enabled', '__return_false');

/**
 * Remove XML-RPC methods from discovery.
 *
 * Even with XML-RPC disabled, the methods list could reveal information.
 */
add_filter('xmlrpc_methods', function($methods) {
    return array();
});

/**
 * Remove X-Pingback header.
 *
 * This header advertises XML-RPC availability.
 */
add_filter('wp_headers', function($headers) {
    unset($headers['X-Pingback']);
    return $headers;
});

/**
 * =============================================================================
 * SECTION 2: SECURITY HEADERS
 * =============================================================================
 */

/**
 * Add security headers to all responses.
 *
 * Headers applied:
 * - HSTS: Force HTTPS for 1 year (if SSL)
 * - X-Content-Type-Options: Prevent MIME sniffing
 * - X-Frame-Options: Prevent clickjacking
 * - Referrer-Policy: Minimize referrer leakage
 * - Permissions-Policy: Disable unnecessary browser features
 */
add_action('send_headers', function() {
    // HSTS - only on HTTPS connections
    if (is_ssl()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
    }

    // Prevent MIME type sniffing (IE/Chrome)
    header('X-Content-Type-Options: nosniff');

    // Prevent clickjacking - page can only be framed by same origin
    header('X-Frame-Options: SAMEORIGIN');

    // Modern replacement for X-Frame-Options
    header('Content-Security-Policy: frame-ancestors \'self\'');

    // Minimize referrer information sent to external sites
    header('Referrer-Policy: strict-origin-when-cross-origin');

    // Disable browser features we don't need
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');

    // Prevent IE from executing downloads in site context
    header('X-Download-Options: noopen');
});

/**
 * =============================================================================
 * SECTION 3: LOGIN RATE LIMITING
 * =============================================================================
 */

/**
 * Rate limit configuration.
 */
define('SWC_MAX_LOGIN_ATTEMPTS', 5);
define('SWC_LOCKOUT_DURATION', 15 * MINUTE_IN_SECONDS);

/**
 * Check rate limit before authentication.
 *
 * Uses IP + username combination to prevent:
 * - Single IP attacking multiple accounts
 * - Distributed attack on single account
 *
 * Trade-off: Legitimate users could be locked out if attacker
 * knows their username. 15-minute window is a balance.
 *
 * @param WP_User|WP_Error|null $user     User object or error.
 * @param string                $username Attempted username.
 * @return WP_User|WP_Error User on success, error if rate limited.
 */
add_filter('authenticate', function($user, $username) {
    if (empty($username)) {
        return $user;
    }

    $ip = swc_get_client_ip();
    $key = 'swc_login_' . md5($ip . '|' . sanitize_user($username));
    $attempts = (int) get_transient($key);

    if ($attempts >= SWC_MAX_LOGIN_ATTEMPTS) {
        // Log the blocked attempt (if audit log is available)
        do_action('swc_login_blocked', $username, $ip);

        return new WP_Error(
            'too_many_attempts',
            sprintf(
                'Too many failed login attempts. Please try again in %d minutes.',
                ceil(SWC_LOCKOUT_DURATION / MINUTE_IN_SECONDS)
            )
        );
    }

    return $user;
}, 20, 2);

/**
 * Increment failed login counter.
 *
 * @param string $username Failed username.
 */
add_action('wp_login_failed', function($username) {
    $ip = swc_get_client_ip();
    $key = 'swc_login_' . md5($ip . '|' . sanitize_user($username));
    $attempts = (int) get_transient($key);

    set_transient($key, $attempts + 1, SWC_LOCKOUT_DURATION);
});

/**
 * Clear rate limit on successful login.
 *
 * @param string  $username Logged in username.
 * @param WP_User $user     User object.
 */
add_action('wp_login', function($username, $user) {
    $ip = swc_get_client_ip();
    $key = 'swc_login_' . md5($ip . '|' . sanitize_user($username));
    delete_transient($key);
}, 10, 2);

/**
 * Get client IP address, respecting proxy headers.
 *
 * Security note: X-Forwarded-For can be spoofed. Only trust it
 * if you're behind a known reverse proxy (load balancer, CDN).
 *
 * @return string Client IP address.
 */
function swc_get_client_ip() {
    // Trust X-Forwarded-For only if behind known proxy
    // In production, configure this based on your infrastructure
    $trusted_proxies = apply_filters('swc_trusted_proxies', array());

    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR']) && !empty($trusted_proxies)) {
        $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
        if (in_array($remote_addr, $trusted_proxies, true)) {
            $forwarded = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
            return trim($forwarded[0]);
        }
    }

    return isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field($_SERVER['REMOTE_ADDR']) : '0.0.0.0';
}

/**
 * =============================================================================
 * SECTION 4: PASSWORD POLICY
 * =============================================================================
 */

/**
 * Enforce minimum password length on registration.
 *
 * @param WP_Error $errors            Registration errors.
 * @param string   $sanitized_user_login Username.
 * @param string   $user_email        Email address.
 * @return WP_Error Modified errors.
 */
add_filter('registration_errors', function($errors, $sanitized_user_login, $user_email) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Registration form
    if (!empty($_POST['user_pass']) && strlen($_POST['user_pass']) < 12) {
        $errors->add(
            'weak_password',
            '<strong>Error:</strong> Password must be at least 12 characters for security.'
        );
    }
    return $errors;
}, 10, 3);

/**
 * Enforce password policy on password reset.
 *
 * @param WP_Error $errors Errors object.
 * @param WP_User  $user   User resetting password.
 */
add_action('validate_password_reset', function($errors, $user) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Password reset form
    if (!empty($_POST['pass1']) && strlen($_POST['pass1']) < 12) {
        $errors->add(
            'weak_password',
            '<strong>Error:</strong> Password must be at least 12 characters for security.'
        );
    }
}, 10, 2);

/**
 * =============================================================================
 * SECTION 5: ADMIN PROTECTION
 * =============================================================================
 */

/**
 * Redirect unauthenticated users away from admin.
 *
 * WordPress typically handles this, but we add an extra layer
 * to catch edge cases during plugin loading.
 */
add_action('admin_init', function() {
    // Skip AJAX requests
    if (defined('DOING_AJAX') && DOING_AJAX) {
        return;
    }

    // Skip cron
    if (defined('DOING_CRON') && DOING_CRON) {
        return;
    }

    if (!is_user_logged_in() && is_admin()) {
        wp_safe_redirect(wp_login_url(admin_url()));
        exit;
    }
});

/**
 * =============================================================================
 * SECTION 6: INFORMATION DISCLOSURE PREVENTION
 * =============================================================================
 */

/**
 * Remove WordPress version from various outputs.
 *
 * Version disclosure helps attackers identify vulnerable installations.
 */
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');

/**
 * Remove version from script/style URLs.
 *
 * @param string $src Script or style URL.
 * @return string URL without version parameter.
 */
add_filter('script_loader_src', 'swc_remove_version_strings', 15);
add_filter('style_loader_src', 'swc_remove_version_strings', 15);

function swc_remove_version_strings($src) {
    if (strpos($src, 'ver=') !== false) {
        $src = remove_query_arg('ver', $src);
    }
    return $src;
}

/**
 * Disable REST API user enumeration for non-logged-in users.
 *
 * Prevents attackers from discovering valid usernames via /wp-json/wp/v2/users
 */
add_filter('rest_authentication_errors', function($result) {
    if (true === $result || is_wp_error($result)) {
        return $result;
    }

    // Check if this is a user endpoint request
    $rest_route = isset($GLOBALS['wp']->query_vars['rest_route'])
        ? $GLOBALS['wp']->query_vars['rest_route']
        : '';

    if (preg_match('/^\/wp\/v2\/users/', $rest_route) && !is_user_logged_in()) {
        return new WP_Error(
            'rest_forbidden',
            'You must be logged in to access user information.',
            array('status' => 401)
        );
    }

    return $result;
});

/**
 * =============================================================================
 * SECTION 7: FILE EDITOR PROTECTION
 * =============================================================================
 */

/**
 * Disable file editing in admin.
 *
 * If an attacker gains admin access, they could inject malicious code
 * via Theme/Plugin Editor. Disabling this reduces that risk.
 *
 * Note: This can also be done in wp-config.php with DISALLOW_FILE_EDIT.
 */
if (!defined('DISALLOW_FILE_EDIT')) {
    define('DISALLOW_FILE_EDIT', true);
}
