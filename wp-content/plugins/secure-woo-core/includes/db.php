<?php
/**
 * Database Schema Management.
 *
 * This file handles creation and management of custom database tables
 * used by the security plugin. Uses WordPress dbDelta for safe updates.
 *
 * Tables Created:
 * - wp_swc_audit_log: Immutable security event log
 * - wp_swc_download_tokens: One-time token tracking
 *
 * Design Decisions:
 * - Uses InnoDB for transaction support
 * - Indexes on frequently queried columns
 * - UTC timestamps for consistency
 * - BIGINT IDs for scalability
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Create or update plugin database tables.
 *
 * Uses dbDelta() which safely handles:
 * - Creating new tables
 * - Adding new columns to existing tables
 * - Modifying column definitions
 *
 * Called on plugin activation.
 *
 * @return void
 */
function swc_create_tables() {
    global $wpdb;

    $charset = $wpdb->get_charset_collate();

    $audit_table = $wpdb->prefix . 'swc_audit_log';
    $tokens_table = $wpdb->prefix . 'swc_download_tokens';

    /**
     * Audit Log Table
     *
     * Stores security events for monitoring and compliance.
     *
     * Columns:
     * - id: Auto-incrementing primary key
     * - event_type: Event classifier (login_failed, download_denied, etc.)
     * - user_id: Associated WordPress user (0 for anonymous)
     * - ip_addr: Client IP address (IPv4 or IPv6)
     * - context: JSON-encoded event-specific data
     * - created_at: UTC timestamp (auto-set on insert)
     *
     * Indexes:
     * - event_type: For filtering by event category
     * - created_at: For date-range queries
     */
    $sql_audit = "CREATE TABLE {$audit_table} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        event_type VARCHAR(64) NOT NULL,
        user_id BIGINT UNSIGNED NULL,
        ip_addr VARCHAR(45) NULL,
        context LONGTEXT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        KEY event_type (event_type),
        KEY created_at (created_at)
    ) {$charset};";

    /**
     * Download Tokens Table
     *
     * Tracks token hashes for one-time use enforcement.
     *
     * Columns:
     * - id: Auto-incrementing primary key
     * - token_hash: SHA-256 hash of token (never store plaintext)
     * - expires_at: Token expiration time (UTC)
     * - used_at: Consumption timestamp (NULL if unused)
     *
     * Indexes:
     * - token_hash: UNIQUE for fast lookup and constraint
     * - expires_at: For cleanup queries
     *
     * Security Note:
     * Storing only the hash prevents token theft from database dump.
     */
    $sql_tokens = "CREATE TABLE {$tokens_table} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        token_hash CHAR(64) NOT NULL,
        expires_at DATETIME NOT NULL,
        used_at DATETIME NULL,
        PRIMARY KEY (id),
        UNIQUE KEY token_hash (token_hash),
        KEY expires_at (expires_at)
    ) {$charset};";

    // Include WordPress upgrade functions
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';

    // Create or update tables
    dbDelta($sql_audit);
    dbDelta($sql_tokens);
}

/**
 * Drop plugin tables.
 *
 * Used during complete uninstallation.
 * WARNING: This permanently deletes all audit logs and token data.
 *
 * @return void
 */
function swc_drop_tables() {
    global $wpdb;

    $audit_table = $wpdb->prefix . 'swc_audit_log';
    $tokens_table = $wpdb->prefix . 'swc_download_tokens';

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
    $wpdb->query("DROP TABLE IF EXISTS {$audit_table}");
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
    $wpdb->query("DROP TABLE IF EXISTS {$tokens_table}");
}

/**
 * Purge expired tokens.
 *
 * Should be called periodically (e.g., via WP-Cron) to prevent
 * table bloat. Tokens older than their expiration are safe to delete.
 *
 * @return int Number of rows deleted.
 */
function swc_purge_expired_tokens() {
    global $wpdb;

    $tokens_table = $wpdb->prefix . 'swc_download_tokens';

    return $wpdb->query(
        "DELETE FROM {$tokens_table} WHERE expires_at < UTC_TIMESTAMP()"
    );
}
