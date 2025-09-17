<?php
/**
 * Admin UI - Audit Log Viewer.
 *
 * This class provides a WordPress admin interface for viewing
 * security audit logs. Designed for security administrators and
 * auditors to investigate incidents and monitor security events.
 *
 * Features:
 * - Paginated log display
 * - Read-only (no modification capability)
 * - XSS-safe output escaping
 * - Capability-protected access
 *
 * Access Control:
 * - Requires 'view_audit_log' capability
 * - Available to: administrator, security_admin, auditor
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_Admin_UI {

    /**
     * Audit log instance for data retrieval.
     *
     * @var SWC_Audit_Log
     */
    private $audit;

    /**
     * Number of log entries per page.
     *
     * @var int
     */
    const PER_PAGE = 50;

    /**
     * Constructor.
     *
     * @param SWC_Audit_Log $audit Audit log instance.
     */
    public function __construct($audit) {
        $this->audit = $audit;
    }

    /**
     * Register admin menu item.
     *
     * Adds the audit log viewer as a submenu under WooCommerce.
     * Called on 'admin_menu' hook.
     *
     * @return void
     */
    public function register_menu() {
        add_submenu_page(
            'woocommerce',                    // Parent slug
            'Security Audit Log',             // Page title
            'Security Audit Log',             // Menu title
            'view_audit_log',                 // Required capability
            'swc-audit-log',                  // Menu slug
            array($this, 'render')            // Callback function
        );
    }

    /**
     * Render the audit log viewer page.
     *
     * Displays a paginated table of security events with:
     * - Event ID
     * - Event type
     * - User ID
     * - Client IP
     * - Timestamp (UTC)
     * - JSON context
     *
     * Security:
     * - All output is escaped with esc_html()
     * - Capability check at entry point
     * - Pagination uses integer-cast page number
     *
     * @return void
     */
    public function render() {
        // Double-check capability (defense in depth)
        if (!current_user_can('view_audit_log')) {
            wp_die(
                'You do not have permission to view this page.',
                'Access Denied',
                array('response' => 403)
            );
        }

        // Calculate pagination
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only page
        $page = isset($_GET['paged']) ? max(1, (int) $_GET['paged']) : 1;
        $offset = ($page - 1) * self::PER_PAGE;

        // Retrieve log entries
        $rows = $this->audit->get_logs(self::PER_PAGE, $offset);

        // Render page
        ?>
        <div class="wrap">
            <h1>Security Audit Log</h1>
            <p>Security events are logged for monitoring and compliance. All times are UTC.</p>

            <table class="widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 60px;">ID</th>
                        <th style="width: 140px;">Event Type</th>
                        <th style="width: 80px;">User ID</th>
                        <th style="width: 120px;">IP Address</th>
                        <th style="width: 160px;">Time (UTC)</th>
                        <th>Context</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($rows)) : ?>
                        <tr>
                            <td colspan="6">No log entries found.</td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($rows as $row) : ?>
                            <tr>
                                <td><?php echo (int) $row->id; ?></td>
                                <td>
                                    <code><?php echo esc_html($row->event_type); ?></code>
                                </td>
                                <td><?php echo (int) $row->user_id; ?></td>
                                <td><?php echo esc_html($row->ip_addr); ?></td>
                                <td><?php echo esc_html($row->created_at); ?></td>
                                <td>
                                    <code style="word-break: break-all;">
                                        <?php echo esc_html($row->context); ?>
                                    </code>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>

            <?php $this->render_pagination($page); ?>
        </div>
        <?php
    }

    /**
     * Render pagination controls.
     *
     * @param int $current_page Current page number.
     * @return void
     */
    private function render_pagination($current_page) {
        $prev_page = max(1, $current_page - 1);
        $next_page = $current_page + 1;

        $base_url = admin_url('admin.php?page=swc-audit-log');

        echo '<div class="tablenav bottom">';
        echo '<div class="tablenav-pages">';

        if ($current_page > 1) {
            printf(
                '<a class="button" href="%s">&laquo; Previous</a> ',
                esc_url(add_query_arg('paged', $prev_page, $base_url))
            );
        }

        printf('<span class="paging-input">Page %d</span>', (int) $current_page);

        printf(
            ' <a class="button" href="%s">Next &raquo;</a>',
            esc_url(add_query_arg('paged', $next_page, $base_url))
        );

        echo '</div>';
        echo '</div>';
    }
}
