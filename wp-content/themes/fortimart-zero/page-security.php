<?php get_header(); ?>
<section class="security-hero">
  <div class="container">
    <div class="row align-items-center g-4">
      <div class="col-lg-7">
        <span class="badge-pill">Security Overview</span>
        <h1 class="section-title">Zero-trust downloads, built for audit confidence.</h1>
        <p class="lead text-muted">FortiMart enforces signed download tokens, role-based access, and immutable audit logging across every purchase.</p>
        <div class="d-flex flex-wrap gap-3 mt-4">
          <a class="button-primary" href="<?php echo esc_url(home_url('/shop')); ?>">Browse Products</a>
          <a class="btn btn-outline-light" href="<?php echo esc_url(home_url('/wp-json/store/v1/security-status')); ?>">View Security Status</a>
        </div>
      </div>
      <div class="col-lg-5">
        <div class="hero-card">
          <h5>Security guarantees</h5>
          <ul class="list-unstyled mt-3 mb-0">
            <li class="mb-2">Signed, expiring download tokens</li>
            <li class="mb-2">Order-bound access validation</li>
            <li class="mb-2">Audit log for login, refunds, downloads</li>
            <li class="mb-2">Admin-only security telemetry</li>
          </ul>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="py-5">
  <div class="container">
    <h2 class="section-title mb-4">Threat model highlights</h2>
    <div class="row g-4 security-grid">
      <div class="col-md-4">
        <div class="card">
          <h5>Credential stuffing</h5>
          <p>Rate limits + strong password policy reduce automated abuse.</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card">
          <h5>Admin compromise</h5>
          <p>RBAC with security-admin and auditor roles isolates access.</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card">
          <h5>Download sharing</h5>
          <p>Short-lived, single-use tokens stop URL replay and hot-linking.</p>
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
          <h2 class="section-title">Audit-ready by design.</h2>
          <p class="mb-0">Every failed login, refund, and download attempt is recorded in an immutable audit log.</p>
        </div>
        <div class="col-lg-4 text-lg-end mt-3 mt-lg-0">
          <a class="button-primary" href="<?php echo esc_url(home_url('/wp-admin/admin.php?page=swc-audit-log')); ?>">View Audit Log</a>
        </div>
      </div>
    </div>
  </div>
</section>
<?php get_footer(); ?>