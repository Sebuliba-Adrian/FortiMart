<?php get_header(); ?>
<section class="py-5">
  <div class="container">
    <h1 class="section-title mb-4"><?php single_post_title(); ?></h1>
    <?php
    if (have_posts()) {
        while (have_posts()) {
            the_post();
            echo '<div class="lead">' . get_the_excerpt() . '</div>';
            the_content();
        }
    }
    ?>
  </div>
</section>
<?php get_footer(); ?>