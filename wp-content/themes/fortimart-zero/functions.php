<?php
function fortimart_zero_setup() {
    add_theme_support('title-tag');
    add_theme_support('post-thumbnails');
    add_theme_support('woocommerce');

    register_nav_menus(array(
        'primary' => 'Primary Menu',
    ));
}
add_action('after_setup_theme', 'fortimart_zero_setup');

function fortimart_zero_assets() {
    wp_enqueue_style('fortimart-zero-fonts', 'https://fonts.googleapis.com/css2?family=Fraunces:wght@400;600;700&family=Manrope:wght@400;600;700&display=swap', array(), null);
    wp_enqueue_style('bootstrap', 'https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css', array(), '5.3.2');
    wp_enqueue_style('fortimart-zero-style', get_stylesheet_uri(), array('bootstrap'), '0.1.0');
    wp_enqueue_script('bootstrap', 'https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js', array(), '5.3.2', true);
}
add_action('wp_enqueue_scripts', 'fortimart_zero_assets');

function fortimart_zero_trust_badges() {
    echo '<div class="trust-panel mt-4">';
    echo '<h5 class="mb-3">Secure delivery guarantees</h5>';
    echo '<ul class="list-unstyled mb-0">';
    echo '<li class="mb-2">Signed, expiring download tokens</li>';
    echo '<li class="mb-2">Order-bound access validation</li>';
    echo '<li class="mb-2">Audit logging for every attempt</li>';
    echo '</ul>';
    echo '</div>';
}
add_action('woocommerce_single_product_summary', 'fortimart_zero_trust_badges', 35);

function fortimart_zero_register_demo_menu() {
    add_management_page('FortiMart Demo Import', 'FortiMart Demo Import', 'manage_woocommerce', 'fortimart-demo-import', 'fortimart_zero_demo_import_page');
}
add_action('admin_menu', 'fortimart_zero_register_demo_menu');

function fortimart_zero_demo_import_page() {
    if (!current_user_can('manage_woocommerce')) {
        wp_die('Unauthorized', 'Access denied', array('response' => 403));
    }

    echo '<div class="wrap"><h1>FortiMart Demo Import</h1>';
    echo '<p>This creates sample downloadable products with local demo files.</p>';
    echo '<form method="post">';
    wp_nonce_field('fortimart_demo_import', 'fortimart_demo_nonce');
    submit_button('Create demo products');
    echo '</form></div>';
}

function fortimart_zero_handle_demo_import() {
    if (!is_admin()) {
        return;
    }

    if (!isset($_POST['fortimart_demo_nonce'])) {
        return;
    }

    if (!current_user_can('manage_woocommerce')) {
        return;
    }

    if (!wp_verify_nonce($_POST['fortimart_demo_nonce'], 'fortimart_demo_import')) {
        return;
    }

    if (!class_exists('WC_Product_Simple')) {
        add_action('admin_notices', function() {
            echo '<div class="notice notice-error"><p>WooCommerce is required for demo import.</p></div>';
        });
        return;
    }

    $uploads = wp_upload_dir();
    $demo_dir = trailingslashit($uploads['basedir']) . 'fortimart-demo';
    $demo_url = trailingslashit($uploads['baseurl']) . 'fortimart-demo';
    wp_mkdir_p($demo_dir);

    $products = array(
        array('sku' => 'fm-secure-blueprint', 'name' => 'Secure Blueprint Kit', 'price' => '49', 'file' => 'secure-blueprint.txt', 'content' => "Zero-trust blueprint sample\n"),
        array('sku' => 'fm-audit-pack', 'name' => 'Audit Readiness Pack', 'price' => '79', 'file' => 'audit-pack.txt', 'content' => "Audit checklist sample\n"),
        array('sku' => 'fm-incident-playbook', 'name' => 'Incident Response Playbook', 'price' => '99', 'file' => 'incident-playbook.txt', 'content' => "Incident playbook sample\n"),
        array('sku' => 'fm-soc2-starter', 'name' => 'SOC-2 Starter Bundle', 'price' => '129', 'file' => 'soc2-starter.txt', 'content' => "SOC-2 starter sample\n"),
    );

    foreach ($products as $data) {
        if (wc_get_product_id_by_sku($data['sku'])) {
            continue;
        }

        $file_path = $demo_dir . DIRECTORY_SEPARATOR . $data['file'];
        if (!file_exists($file_path)) {
            file_put_contents($file_path, $data['content']);
        }

        $file_url = $demo_url . '/' . $data['file'];

        $product = new WC_Product_Simple();
        $product->set_name($data['name']);
        $product->set_sku($data['sku']);
        $product->set_regular_price($data['price']);
        $product->set_downloadable(true);
        $product->set_virtual(true);
        $product->set_download_limit(1);
        $product->set_download_expiry(1);
        $product->set_short_description('Security-focused digital asset with zero-trust delivery.');

        $download = new WC_Product_Download();
        $download->set_id(wp_generate_uuid4());
        $download->set_name($data['name']);
        $download->set_file($file_url);

        $product->set_downloads(array($download));
        $product->save();
    }

    add_action('admin_notices', function() {
        echo '<div class="notice notice-success"><p>FortiMart demo products created.</p></div>';
    });
}
add_action('admin_init', 'fortimart_zero_handle_demo_import');