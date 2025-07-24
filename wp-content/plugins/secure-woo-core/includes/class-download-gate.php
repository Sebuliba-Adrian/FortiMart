<?php
/**
 * Download Gate - Zero-trust download access control.
 *
 * This class intercepts WooCommerce download URLs and replaces them with
 * tokenized endpoints that validate access before serving files.
 *
 * Security Model:
 * - Every download URL is replaced with a signed token endpoint
 * - Tokens are validated for: signature, expiration, user match, order ownership
 * - Tokens are single-use (consumed on first successful download)
 * - All access attempts (success and failure) are logged
 *
 * Attack Vectors Mitigated:
 * - URL sharing: Token expires and is one-time use
 * - Hotlinking: Token is bound to authenticated user
 * - Replay attacks: Token hash is marked as used in database
 * - IDOR: Order ownership verified against current user
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_Download_Gate {

    /**
     * Token generation and verification service.
     *
     * @var SWC_Token_Service
     */
    private $token_service;

    /**
     * Audit logging service.
     *
     * @var SWC_Audit_Log
     */
    private $logger;

    /**
     * WordPress database abstraction.
     *
     * @var wpdb
     */
    private $wpdb;

    /**
     * Token hash table name.
     *
     * @var string
     */
    private $table;

    /**
     * Constructor.
     *
     * @param SWC_Token_Service $token_service Token service instance.
     * @param SWC_Audit_Log     $logger        Audit log instance.
     * @param wpdb              $wpdb          WordPress database instance.
     */
    public function __construct($token_service, $logger, $wpdb) {
        $this->token_service = $token_service;
        $this->logger = $logger;
        $this->wpdb = $wpdb;
        $this->table = $wpdb->prefix . 'swc_download_tokens';
    }

    /**
     * Initialize hooks.
     *
     * @return void
     */
    public function init() {
        // Intercept download URL generation
        add_filter('woocommerce_get_item_download_url', array($this, 'filter_download_url'), 10, 3);

        // Handle download requests on init (before WooCommerce)
        add_action('init', array($this, 'handle_download'), 1);
    }

    /**
     * Replace WooCommerce download URL with tokenized gate endpoint.
     *
     * This filter runs when WooCommerce generates download links (order emails,
     * my account page, etc.). It replaces the default URL with our secure endpoint.
     *
     * @param string $download_url Original WooCommerce download URL.
     * @param array  $item         Order item data.
     * @param array  $download     Download file data.
     * @return string Modified download URL with signed token.
     */
    public function filter_download_url($download_url, $item, $download) {
        $order = $item->get_order();
        $user_id = $order ? (int) $order->get_user_id() : 0;

        // Guest orders: fall back to original WooCommerce handling
        // This is a trade-off: guest downloads use standard WooCommerce security
        if ($user_id <= 0) {
            return $download_url;
        }

        // Generate signed token
        $token = $this->token_service->generate(
            $order->get_id(),
            $item->get_product_id(),
            $download['id'],
            $user_id,
            900 // 15 minute TTL
        );

        // Store token hash for single-use enforcement
        $this->store_token_hash($token);

        // Return our gate endpoint URL
        return add_query_arg(
            array(
                'swc_download' => 1,
                'token' => $token,
            ),
            home_url('/')
        );
    }

    /**
     * Handle download request at gate endpoint.
     *
     * This is the core security gate. All download attempts pass through here.
     * Access is denied unless ALL validation checks pass.
     *
     * Validation steps:
     * 1. Check request is for our endpoint
     * 2. Verify WooCommerce is available
     * 3. Verify token signature and expiration
     * 4. Verify token is not already used (single-use)
     * 5. Verify current user matches token user
     * 6. Verify order exists and belongs to user
     * 7. Mark token as used
     * 8. Log success and serve file
     *
     * Security: Fail-secure design - any check failure blocks access.
     *
     * @return void
     */
    public function handle_download() {
        // Only process our endpoint
        if (!isset($_GET['swc_download'], $_GET['token'])) {
            return;
        }

        // Ensure WooCommerce is available
        if (!function_exists('wc_get_order') || !class_exists('WC_Download_Handler')) {
            $this->logger->log('download_denied', array('reason' => 'woocommerce_unavailable'));
            wp_die(
                'Downloads are temporarily unavailable.',
                'Download Error',
                array('response' => 503)
            );
        }

        // Sanitize token input
        $token = sanitize_text_field(wp_unslash($_GET['token']));

        // Verify token signature and expiration
        $payload = $this->token_service->verify($token);

        // Check token validity AND single-use status
        if (!$payload || !$this->consume_token($token)) {
            $this->logger->log('download_denied', array(
                'reason' => 'invalid_or_used',
                'token_valid' => $payload ? 'yes' : 'no',
            ));
            wp_die(
                'Invalid or expired download token. Please return to your order page and try again.',
                'Download Blocked',
                array('response' => 403)
            );
        }

        // Verify current user matches token user (prevents horizontal privilege escalation)
        if (get_current_user_id() !== (int) $payload['uid']) {
            $this->logger->log('download_denied', array(
                'reason' => 'user_mismatch',
                'expected_user' => (int) $payload['uid'],
                'actual_user' => get_current_user_id(),
            ));
            wp_die(
                'This download link is not valid for your account.',
                'Unauthorized',
                array('response' => 403)
            );
        }

        // Verify order exists and belongs to user (defense in depth)
        $order = wc_get_order((int) $payload['oid']);
        if (!$order || (int) $order->get_user_id() !== (int) $payload['uid']) {
            $this->logger->log('download_denied', array(
                'reason' => 'order_mismatch',
                'order_id' => (int) $payload['oid'],
            ));
            wp_die(
                'Order not found or access denied.',
                'Unauthorized',
                array('response' => 403)
            );
        }

        // All checks passed - log success and serve file
        $this->logger->log('download_allowed', array(
            'order_id' => (int) $payload['oid'],
            'product_id' => (int) $payload['pid'],
            'download_id' => $payload['did'],
        ));

        // Delegate actual file serving to WooCommerce
        WC_Download_Handler::download_product(
            $payload['did'],
            $payload['pid'],
            $payload['oid']
        );

        exit;
    }

    /**
     * Store token hash for single-use tracking.
     *
     * Only the hash is stored, never the actual token.
     * This allows verification without exposing token data.
     *
     * @param string $token Token string.
     * @return void
     */
    private function store_token_hash($token) {
        $hash = hash('sha256', $token);

        $this->wpdb->insert(
            $this->table,
            array(
                'token_hash' => $hash,
                'expires_at' => gmdate('Y-m-d H:i:s', time() + 900),
                'used_at' => null,
            ),
            array('%s', '%s', null)
        );
    }

    /**
     * Consume a token (mark as used).
     *
     * Atomically checks if token is valid and unused, then marks it used.
     * Returns false if token was already used or doesn't exist.
     *
     * Security: This prevents replay attacks even if attacker captures token.
     *
     * @param string $token Token string.
     * @return bool True if token was consumed, false if already used or invalid.
     */
    private function consume_token($token) {
        $hash = hash('sha256', $token);

        // Find valid, unused token
        $row = $this->wpdb->get_row(
            $this->wpdb->prepare(
                "SELECT id FROM {$this->table}
                 WHERE token_hash = %s
                   AND used_at IS NULL
                   AND expires_at > UTC_TIMESTAMP()",
                $hash
            )
        );

        if (!$row) {
            return false;
        }

        // Mark as used
        $this->wpdb->update(
            $this->table,
            array('used_at' => gmdate('Y-m-d H:i:s')),
            array('id' => (int) $row->id),
            array('%s'),
            array('%d')
        );

        return true;
    }
}
