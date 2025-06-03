<?php
/**
 * Plugin Name: Secure Woo Core
 * Plugin URI: https://github.com/fortimart/secure-woo-core
 * Description: Security-first WooCommerce enhancements: zero-trust downloads, RBAC, audit logging, and security telemetry.
 * Version: 1.0.0
 * Author: FortiMart Security Team
 * License: GPL-2.0-or-later
 * Requires PHP: 8.0
 * Requires at least: 6.0
 * WC requires at least: 7.0
 *
 * Security Features:
 * - HMAC-signed, expiring, one-time-use download tokens
 * - Role-based access control with custom capabilities
 * - Immutable audit logging for security events
 * - REST API for security observability (admin-only)
 *
 * Architecture:
 * This plugin follows dependency injection and single-responsibility principles.
 * Each class in /includes handles one concern and receives its dependencies via constructor.
 *
 * @package SecureWooCore
 */

// Prevent direct access - security best practice
if (!defined('ABSPATH')) {
    exit;
}

// Define plugin constants for maintainability
define('SWC_VERSION', '1.0.0');
define('SWC_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('SWC_PLUGIN_URL', plugin_dir_url(__FILE__));

// Load dependencies in order
require_once SWC_PLUGIN_DIR . 'includes/util-crypto.php';
require_once SWC_PLUGIN_DIR . 'includes/db.php';
require_once SWC_PLUGIN_DIR . 'includes/class-token-service.php';
require_once SWC_PLUGIN_DIR . 'includes/class-audit-log.php';
require_once SWC_PLUGIN_DIR . 'includes/class-download-gate.php';
require_once SWC_PLUGIN_DIR . 'includes/class-rbac.php';
require_once SWC_PLUGIN_DIR . 'includes/class-rest.php';
require_once SWC_PLUGIN_DIR . 'includes/class-admin-ui.php';

/**
 * Plugin activation hook.
 *
 * Creates database tables and registers custom roles.
 * This runs once when the plugin is activated.
 *
 * Security consideration: Roles are persistent in WordPress.
 * If plugin is deactivated, roles remain. This is intentional
 * to prevent accidental capability loss.
 *
 * @return void
 */
function swc_activate() {
    // Create custom tables for audit logs and token tracking
    swc_create_tables();

    // Register security roles and capabilities
    $rbac = new SWC_RBAC();
    $rbac->register_roles();
    $rbac->add_caps_to_admin();

    // Flush rewrite rules for REST endpoint
    flush_rewrite_rules();
}
register_activation_hook(__FILE__, 'swc_activate');

/**
 * Plugin deactivation hook.
 *
 * Note: We intentionally do NOT remove roles or tables on deactivation.
 * This prevents data loss and maintains security audit trail.
 * Use uninstall.php for complete cleanup if needed.
 *
 * @return void
 */
function swc_deactivate() {
    flush_rewrite_rules();
}
register_deactivation_hook(__FILE__, 'swc_deactivate');

/**
 * Main plugin initialization.
 *
 * Runs on 'plugins_loaded' to ensure WooCommerce and other
 * dependencies are available. Uses dependency injection for
 * testability and clear component relationships.
 *
 * @return void
 */
function swc_init() {
    global $wpdb;

    // Initialize audit logger first - other components depend on it
    $audit = new SWC_Audit_Log($wpdb);
    $audit->hook_events();

    // Register REST API for security telemetry
    $rest = new SWC_Rest($audit);
    add_action('rest_api_init', array($rest, 'register'));

    // WooCommerce-dependent features
    if (!class_exists('WooCommerce')) {
        // Graceful degradation: show notice but don't break site
        add_action('admin_notices', function() {
            if (!current_user_can('activate_plugins')) {
                return;
            }
            echo '<div class="notice notice-warning"><p>';
            echo '<strong>Secure Woo Core:</strong> WooCommerce is required for download gating and the full audit UI. ';
            echo 'Core security features (REST API, audit logging) remain active.';
            echo '</p></div>';
        });
        return;
    }

    // Initialize token service with derived secret
    $token_service = new SWC_Token_Service();

    // Initialize download gate - intercepts and validates download requests
    $gate = new SWC_Download_Gate($token_service, $audit, $wpdb);
    $gate->init();

    // Initialize admin UI for audit log viewing
    $admin_ui = new SWC_Admin_UI($audit);
    add_action('admin_menu', array($admin_ui, 'register_menu'));
}
add_action('plugins_loaded', 'swc_init');

/**
 * Add settings link to plugins page.
 *
 * @param array $links Existing plugin action links.
 * @return array Modified links array.
 */
function swc_plugin_action_links($links) {
    if (current_user_can('view_audit_log')) {
        $settings_link = '<a href="' . admin_url('admin.php?page=swc-audit-log') . '">Audit Log</a>';
        array_unshift($links, $settings_link);
    }
    return $links;
}
add_filter('plugin_action_links_' . plugin_basename(__FILE__), 'swc_plugin_action_links');
