<?php
get_header();
?>
<section class="product-hero">
  <div class="container">
    <div class="row align-items-center">
      <div class="col-lg-8">
        <span class="badge-pill">Verified Download</span>
        <h1><?php the_title(); ?></h1>
        <p class="text-muted">Every purchase is protected by signed, expiring download tokens.</p>
      </div>
      <div class="col-lg-4 text-lg-end">
        <?php woocommerce_breadcrumb(); ?>
      </div>
    </div>
  </div>
</section>

<section class="py-4">
  <div class="container">
    <?php
    while (have_posts()) {
        the_post();
        do_action('woocommerce_before_single_product');

        if (post_password_required()) {
            echo get_the_password_form();
            return;
        }

        echo '<div class="row g-5">';
        echo '<div class="col-lg-6">';
        do_action('woocommerce_before_single_product_summary');
        echo '</div>';
        echo '<div class="col-lg-6">';
        do_action('woocommerce_single_product_summary');
        echo '</div>';
        echo '</div>';

        do_action('woocommerce_after_single_product_summary');
        do_action('woocommerce_after_single_product');
    }
    ?>
  </div>
</section>
<?php
get_footer();