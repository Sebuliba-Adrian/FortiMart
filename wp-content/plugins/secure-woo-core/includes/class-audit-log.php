<?php
/**
 * Audit Log - Immutable security event logging.
 *
 * This class provides append-only logging for security-relevant events.
 * Logs are designed to support incident investigation, compliance
 * requirements, and security monitoring.
 *
 * Events Logged:
 * - Failed login attempts (credential stuffing detection)
 * - Role changes (privilege escalation tracking)
 * - Order refunds (financial audit trail)
 * - Download attempts (both allowed and denied)
 *
 * Design Decisions:
 * - Append-only: No delete or update methods for immutability
 * - Minimal PII: Stores user ID, not full details
 * - Structured context: JSON for flexible, queryable metadata
 * - UTC timestamps: Consistent across timezones
 *
 * GDPR Considerations:
 * - IP addresses are personal data under GDPR
 * - Retention policy should be implemented
 * - Legitimate interest basis for security logging
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_Audit_Log {

    /**
     * WordPress database abstraction.
     *
     * @var wpdb
     */
    private $wpdb;

    /**
     * Audit log table name.
     *
     * @var string
     */
    private $table;

    /**
     * Constructor.
     *
     * @param wpdb $wpdb WordPress database instance.
     */
    public function __construct($wpdb) {
        $this->wpdb = $wpdb;
        $this->table = $wpdb->prefix . 'swc_audit_log';
    }

    /**
     * Log a security event.
     *
     * All events are logged with:
     * - Event type (for filtering and alerting)
     * - User ID (0 for anonymous/failed auth)
     * - Client IP (for correlation and blocking)
     * - JSON context (event-specific details)
     * - UTC timestamp (auto-set by database)
     *
     * @param string     $event_type Event classifier (e.g., 'login_failed', 'download_denied').
     * @param array      $context    Additional context data (will be JSON-encoded).
     * @param int|null   $user_id    User ID, or null to use current user.
     * @return void
     */
    public function log($event_type, array $context = array(), $user_id = null) {
        $this->wpdb->insert(
            $this->table,
            array(
                'event_type' => sanitize_key($event_type),
                'user_id'    => $user_id !== null ? (int) $user_id : get_current_user_id(),
                'ip_addr'    => $this->get_client_ip(),
                'context'    => wp_json_encode($context),
            ),
            array('%s', '%d', '%s', '%s')
        );
    }

    /**
     * Register event hooks for automatic logging.
     *
     * This method sets up WordPress hooks to automatically log
     * security-relevant events without requiring manual calls.
     *
     * @return void
     */
    public function hook_events() {
        // Log failed login attempts for credential stuffing detection
        add_action('wp_login_failed', function($username) {
            $this->log('login_failed', array(
                'username' => sanitize_user($username),
            ), 0);
        });

        // Log role changes for privilege escalation tracking
        add_action('set_user_role', function($user_id, $role, $old_roles) {
            $this->log('role_change', array(
                'new_role'  => $role,
                'old_roles' => $old_roles,
            ), $user_id);
        }, 10, 3);

        // Log order refunds for financial audit trail
        add_action('woocommerce_order_refunded', function($order_id, $refund_id) {
            $this->log('order_refunded', array(
                'order_id'  => (int) $order_id,
                'refund_id' => (int) $refund_id,
            ));
        }, 10, 2);

        // Log successful logins (optional, for session tracking)
        add_action('wp_login', function($username, $user) {
            $this->log('login_success', array(), $user->ID);
        }, 10, 2);
    }

    /**
     * Retrieve audit log entries.
     *
     * Returns logs in reverse chronological order (newest first).
     * Uses prepared statements to prevent SQL injection.
     *
     * @param int $limit  Maximum number of entries to return.
     * @param int $offset Number of entries to skip.
     * @return array Array of log entry objects.
     */
    public function get_logs($limit = 50, $offset = 0) {
        $limit = (int) $limit;
        $offset = (int) $offset;

        return $this->wpdb->get_results(
            $this->wpdb->prepare(
                "SELECT * FROM {$this->table} ORDER BY id DESC LIMIT %d OFFSET %d",
                $limit,
                $offset
            )
        );
    }

    /**
     * Count events by type for a specific date.
     *
     * Used by the REST API for security dashboard metrics.
     *
     * @param string $event_type Event type to count.
     * @param string $date       Date in Y-m-d format.
     * @return int Number of matching events.
     */
    public function count_events($event_type, $date) {
        return (int) $this->wpdb->get_var(
            $this->wpdb->prepare(
                "SELECT COUNT(*) FROM {$this->table}
                 WHERE event_type = %s AND DATE(created_at) = %s",
                $event_type,
                $date
            )
        );
    }

    /**
     * Get the timestamp of the last security incident.
     *
     * Security incidents are defined as: login_failed, download_denied.
     *
     * @return string|null ISO 8601 timestamp or null if none found.
     */
    public function get_last_incident() {
        return $this->wpdb->get_var(
            $this->wpdb->prepare(
                "SELECT created_at FROM {$this->table}
                 WHERE event_type IN (%s, %s)
                 ORDER BY id DESC LIMIT 1",
                'download_denied',
                'login_failed'
            )
        );
    }

    /**
     * Get client IP address.
     *
     * @return string|null Client IP or null if unavailable.
     */
    private function get_client_ip() {
        if (isset($_SERVER['REMOTE_ADDR'])) {
            return sanitize_text_field($_SERVER['REMOTE_ADDR']);
        }
        return null;
    }
}
