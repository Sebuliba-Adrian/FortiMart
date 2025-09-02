<?php
/**
 * REST API - Security telemetry endpoint.
 *
 * This class provides a read-only REST API endpoint for security
 * observability. It returns aggregate metrics suitable for dashboards
 * and monitoring systems.
 *
 * Endpoint:
 * GET /wp-json/store/v1/security-status
 *
 * Security Design:
 * - Protected by capability check (view_security_status)
 * - Read-only (no write operations)
 * - Returns aggregates only (no PII or sensitive details)
 * - Suitable for external monitoring integration
 *
 * Response Format:
 * {
 *   "failed_logins_today": 5,
 *   "orders_today": 12,
 *   "download_attempts_today": 8,
 *   "last_security_incident": "2024-01-15T14:30:00"
 * }
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_Rest {

    /**
     * Audit log instance for querying events.
     *
     * @var SWC_Audit_Log
     */
    private $audit;

    /**
     * Constructor.
     *
     * @param SWC_Audit_Log $audit Audit log instance.
     */
    public function __construct($audit) {
        $this->audit = $audit;
    }

    /**
     * Register REST API routes.
     *
     * Called on 'rest_api_init' hook.
     *
     * @return void
     */
    public function register() {
        register_rest_route('store/v1', '/security-status', array(
            'methods'             => 'GET',
            'callback'            => array($this, 'handle'),
            'permission_callback' => array($this, 'check_permission'),
        ));
    }

    /**
     * Check if request is authorized.
     *
     * Security: Uses capability check, not just authentication.
     * This ensures only designated security roles can access.
     *
     * @return bool True if authorized.
     */
    public function check_permission() {
        return current_user_can('view_security_status');
    }

    /**
     * Handle security status request.
     *
     * Aggregates data from audit logs and WooCommerce orders.
     * Designed for dashboard integration and monitoring.
     *
     * @return WP_REST_Response Security metrics response.
     */
    public function handle() {
        global $wpdb;

        $table = $wpdb->prefix . 'swc_audit_log';
        $today = gmdate('Y-m-d');

        // Count failed logins today
        $failed_logins = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$table}
                 WHERE event_type = %s AND DATE(created_at) = %s",
                'login_failed',
                $today
            )
        );

        // Count download attempts today (both allowed and denied)
        $download_attempts = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$table}
                 WHERE event_type IN (%s, %s) AND DATE(created_at) = %s",
                'download_allowed',
                'download_denied',
                $today
            )
        );

        // Count orders today (requires WooCommerce)
        $orders_today = 0;
        if (function_exists('wc_get_orders')) {
            $orders = wc_get_orders(array(
                'limit'        => -1,
                'return'       => 'ids',
                'date_created' => '>=' . $today . ' 00:00:00',
            ));
            $orders_today = is_array($orders) ? count($orders) : 0;
        }

        // Get timestamp of last security incident
        $last_incident = $wpdb->get_var(
            $wpdb->prepare(
                "SELECT created_at FROM {$table}
                 WHERE event_type IN (%s, %s)
                 ORDER BY id DESC LIMIT 1",
                'download_denied',
                'login_failed'
            )
        );

        return rest_ensure_response(array(
            'failed_logins_today'      => $failed_logins,
            'orders_today'             => $orders_today,
            'download_attempts_today'  => $download_attempts,
            'last_security_incident'   => $last_incident,
        ));
    }
}
