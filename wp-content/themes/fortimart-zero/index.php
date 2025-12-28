<?php get_header(); ?>
<section class="py-5">
  <div class="container">
    <h1 class="section-title mb-4">FortiMart Updates</h1>
    <div class="row g-4">
      <?php
      if (have_posts()) {
          while (have_posts()) {
              the_post();
              echo '<div class="col-md-6">';
              echo '<div class="card p-4">';
              echo '<h5>' . esc_html(get_the_title()) . '</h5>';
              echo '<p class="text-muted">' . esc_html(get_the_date()) . '</p>';
              echo '<div>' . wp_kses_post(get_the_excerpt()) . '</div>';
              echo '</div>';
              echo '</div>';
          }
      } else {
          echo '<p>No posts found.</p>';
      }
      ?>
    </div>
  </div>
</section>
<?php get_footer(); ?>