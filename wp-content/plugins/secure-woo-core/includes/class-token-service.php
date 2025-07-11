<?php
/**
 * Token Service - HMAC-signed download tokens.
 *
 * This class generates and verifies cryptographically signed tokens
 * for secure, time-limited, user-bound download access.
 *
 * Security Design:
 * - Uses HMAC-SHA256 for message authentication
 * - Derives secret from WordPress AUTH_KEY + SECURE_AUTH_KEY
 * - Includes expiration timestamp in payload
 * - Includes random nonce to prevent prediction
 * - Uses timing-safe comparison to prevent timing attacks
 *
 * Why HMAC over JWT?
 * - Simpler, smaller attack surface
 * - No algorithm confusion vulnerability
 * - No external library dependencies
 * - Easier to audit
 *
 * Token Format:
 * base64url(JSON payload) . base64url(HMAC signature)
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_Token_Service {

    /**
     * Derived signing secret.
     *
     * Created from WordPress auth keys to ensure uniqueness per installation.
     * Binary format for HMAC efficiency.
     *
     * @var string
     */
    private $secret;

    /**
     * Default token TTL in seconds.
     *
     * @var int
     */
    const DEFAULT_TTL = 900; // 15 minutes

    /**
     * Constructor - derives signing secret from WordPress keys.
     *
     * Security note: If AUTH_KEY or SECURE_AUTH_KEY are compromised,
     * an attacker can forge tokens. Protect wp-config.php.
     */
    public function __construct() {
        // Derive a unique secret from WordPress installation keys
        // Using binary output for efficiency with hash_hmac
        $this->secret = hash('sha256', AUTH_KEY . SECURE_AUTH_KEY, true);
    }

    /**
     * Generate a signed download token.
     *
     * Creates a token containing order, product, download, and user identifiers
     * along with expiration time and a random nonce for uniqueness.
     *
     * @param int    $order_id    WooCommerce order ID.
     * @param int    $product_id  WooCommerce product ID.
     * @param string $download_id WooCommerce download file ID.
     * @param int    $user_id     WordPress user ID.
     * @param int    $ttl_seconds Token lifetime in seconds (default 900).
     * @return string Signed token string.
     */
    public function generate($order_id, $product_id, $download_id, $user_id, $ttl_seconds = self::DEFAULT_TTL) {
        $payload = array(
            'oid'   => (int) $order_id,      // Order ID
            'pid'   => (int) $product_id,    // Product ID
            'did'   => (string) $download_id, // Download file ID
            'uid'   => (int) $user_id,       // User ID (for binding)
            'exp'   => time() + (int) $ttl_seconds, // Expiration timestamp
            'nonce' => wp_generate_password(16, false, false), // Random nonce
        );

        // Encode payload as JSON
        $json = wp_json_encode($payload);

        // Create HMAC signature (binary for efficiency)
        $sig = hash_hmac('sha256', $json, $this->secret, true);

        // Concatenate URL-safe base64 encoded payload and signature
        return swc_base64url_encode($json) . '.' . swc_base64url_encode($sig);
    }

    /**
     * Verify a token and extract its payload.
     *
     * Validates:
     * 1. Token format (two parts separated by dot)
     * 2. Signature authenticity (HMAC verification)
     * 3. Expiration time (not expired)
     *
     * Security notes:
     * - Uses timing-safe comparison to prevent timing attacks
     * - Does not reveal reason for failure to caller
     * - Returns false for any validation failure
     *
     * @param string $token Token string to verify.
     * @return array|false Payload array on success, false on any failure.
     */
    public function verify($token) {
        // Validate token format
        $parts = explode('.', $token);
        if (count($parts) !== 2) {
            return false;
        }

        // Decode components
        $json = swc_base64url_decode($parts[0]);
        $sig = swc_base64url_decode($parts[1]);

        // Verify signature with timing-safe comparison
        $expected = hash_hmac('sha256', $json, $this->secret, true);
        if (!swc_timing_safe_equals($expected, $sig)) {
            return false;
        }

        // Parse and validate payload
        $payload = json_decode($json, true);
        if (!is_array($payload)) {
            return false;
        }

        // Check expiration
        if (empty($payload['exp']) || time() > (int) $payload['exp']) {
            return false;
        }

        return $payload;
    }
}
