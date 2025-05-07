<?php
?><!doctype html>
<html <?php language_attributes(); ?>>
<head>
  <meta charset="<?php bloginfo('charset'); ?>">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <?php wp_head(); ?>
</head>
<body <?php body_class(); ?>>
<a class="skip-link" href="#content">Skip to content</a>
<nav class="navbar navbar-expand-lg navbar-dark py-3">
  <div class="container">
    <a class="navbar-brand brand" href="<?php echo esc_url(home_url('/')); ?>">FortiMart</a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#primaryNav" aria-controls="primaryNav" aria-expanded="false" aria-label="Toggle navigation">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="primaryNav">
      <?php
      wp_nav_menu(array(
          'theme_location' => 'primary',
          'menu_class' => 'navbar-nav ms-auto mb-2 mb-lg-0 gap-lg-3',
          'container' => false,
          'fallback_cb' => '__return_false',
          'depth' => 1,
      ));
      ?>
    </div>
  </div>
</nav>
<main id="content">