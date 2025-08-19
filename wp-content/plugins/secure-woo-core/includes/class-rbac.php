<?php
/**
 * RBAC - Role-Based Access Control.
 *
 * This class manages custom WordPress roles and capabilities for
 * security-focused access control. It implements the principle of
 * least privilege by granting only necessary permissions.
 *
 * Custom Roles:
 * - security_admin: Can view logs and manage security settings
 * - auditor: Read-only access to audit logs
 *
 * Custom Capabilities:
 * - view_audit_log: Access to security audit log viewer
 * - manage_security_settings: Can modify security configuration
 * - view_security_status: Access to REST API security metrics
 *
 * Why Not Use Default Roles?
 * - Administrator: Too powerful for audit-only tasks
 * - Editor/Author: No security-relevant capabilities
 * - Custom roles enforce separation of duties
 *
 * GDPR Relevance:
 * - Auditor role supports data protection officer access
 * - Separation of duties required by many compliance frameworks
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class SWC_RBAC {

    /**
     * Custom capabilities defined by this plugin.
     *
     * @var array
     */
    const CAPABILITIES = array(
        'view_audit_log',
        'manage_security_settings',
        'view_security_status',
    );

    /**
     * Register custom security roles.
     *
     * Called on plugin activation. Roles persist in database
     * until explicitly removed.
     *
     * Note: If role exists, add_role() returns null but doesn't fail.
     *
     * @return void
     */
    public function register_roles() {
        // Security Admin: Full security management access
        add_role('security_admin', 'Security Admin', array(
            'read'                      => true,  // Required for dashboard access
            'view_audit_log'            => true,
            'manage_security_settings'  => true,
            'view_security_status'      => true,
        ));

        // Auditor: Read-only access to security information
        add_role('auditor', 'Auditor', array(
            'read'                 => true,  // Required for dashboard access
            'view_audit_log'       => true,
            'view_security_status' => true,
            // Note: No manage_security_settings capability
        ));
    }

    /**
     * Grant security capabilities to administrators.
     *
     * Administrators should have access to all security features
     * while also having the custom capabilities for explicit checks.
     *
     * @return void
     */
    public function add_caps_to_admin() {
        $admin = get_role('administrator');

        if (!$admin) {
            return;
        }

        foreach (self::CAPABILITIES as $cap) {
            $admin->add_cap($cap);
        }
    }

    /**
     * Remove custom capabilities from administrators.
     *
     * Used during plugin uninstallation.
     *
     * @return void
     */
    public function remove_caps_from_admin() {
        $admin = get_role('administrator');

        if (!$admin) {
            return;
        }

        foreach (self::CAPABILITIES as $cap) {
            $admin->remove_cap($cap);
        }
    }

    /**
     * Remove custom roles.
     *
     * Used during plugin uninstallation.
     * Warning: This removes roles from all users who have them.
     *
     * @return void
     */
    public function remove_roles() {
        remove_role('security_admin');
        remove_role('auditor');
    }

    /**
     * Get all custom capabilities defined by this plugin.
     *
     * @return array List of capability names.
     */
    public function get_capabilities() {
        return self::CAPABILITIES;
    }

    /**
     * Check if user has any security role.
     *
     * @param int|null $user_id User ID or null for current user.
     * @return bool True if user has security_admin or auditor role.
     */
    public function has_security_role($user_id = null) {
        if ($user_id === null) {
            $user_id = get_current_user_id();
        }

        $user = get_userdata($user_id);

        if (!$user) {
            return false;
        }

        return in_array('security_admin', $user->roles, true)
            || in_array('auditor', $user->roles, true)
            || in_array('administrator', $user->roles, true);
    }
}
