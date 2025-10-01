<?php get_header(); ?>
<section class="hero">
  <div class="container">
    <div class="row align-items-center g-4">
      <div class="col-lg-7 fade-in">
        <span class="badge-pill">Zero-Trust Downloads • Audit-Ready</span>
        <h1>Secure digital products, built for serious buyers and auditors.</h1>
        <p>FortiMart ships security-first WooCommerce downloads with signed tokens, RBAC, and immutable audit logs. Clean UX, real-world trade-offs.</p>
        <div class="d-flex flex-wrap gap-3 mt-4">
          <a class="button-primary" href="<?php echo esc_url(home_url('/shop')); ?>">Shop Secure Assets</a>
          <a class="btn btn-outline-light" href="<?php echo esc_url(home_url('/security')); ?>">Security Overview</a>
        </div>
      </div>
      <div class="col-lg-5 fade-in">
        <div class="hero-card">
          <div class="row g-3">
            <div class="col-6">
              <div class="stat-card">
                <div class="text-uppercase text-muted" style="font-size: 0.75rem;">Downloads</div>
                <div class="h4">Tokenized</div>
              </div>
            </div>
            <div class="col-6">
              <div class="stat-card">
                <div class="text-uppercase text-muted" style="font-size: 0.75rem;">Audit Events</div>
                <div class="h4">Immutable</div>
              </div>
            </div>
            <div class="col-12">
              <div class="stat-card">
                <div class="text-uppercase text-muted" style="font-size: 0.75rem;">Security Status API</div>
                <div class="h4">Admin Only</div>
              </div>
            </div>
            <div class="col-12">
              <div class="stat-card">
                <div class="text-uppercase text-muted" style="font-size: 0.75rem;">Compliance Ready</div>
                <div class="h4">GDPR-Aware</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="py-5">
  <div class="container">
    <div class="d-flex align-items-center justify-content-between mb-4">
      <h2 class="section-title">Featured secure assets</h2>
      <span class="text-muted">Digitally delivered, instantly verified</span>
    </div>
    <div class="fade-in">
      <?php
      if (class_exists('WooCommerce')) {
          echo do_shortcode('[products limit="8" columns="4" orderby="date" order="DESC"]');
      } else {
          echo '<div class="alert alert-warning">WooCommerce is not active. Enable it to display products.</div>';
      }
      ?>
    </div>
  </div>
</section>

<section class="py-5">
  <div class="container">
    <h2 class="section-title mb-4">Why teams trust FortiMart</h2>
    <div class="row g-4 feature-grid">
      <div class="col-md-4">
        <div class="card">
          <h5>Zero-Trust Downloads</h5>
          <p>Signed, expiring tokens bound to user and order. Shared URLs fail fast.</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card">
          <h5>RBAC You Can Explain</h5>
          <p>Security admin and auditor roles keep visibility separated from configuration.</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card">
          <h5>Audit-Ready Logging</h5>
          <p>Immutable logs for login failures, refunds, and download attempts.</p>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="py-5">
  <div class="container">
    <div class="cta">
      <div class="row align-items-center">
        <div class="col-lg-8">
          <h2 class="section-title">Security posture, visible by design.</h2>
          <p class="mb-0">Admin-only telemetry endpoint surfaces failed logins, downloads, and incidents without leaking sensitive data.</p>
        </div>
        <div class="col-lg-4 text-lg-end mt-3 mt-lg-0">
          <a class="button-primary" href="<?php echo esc_url(home_url('/wp-json/store/v1/security-status')); ?>">View Status</a>
        </div>
      </div>
    </div>
  </div>
</section>
<?php get_footer(); ?>