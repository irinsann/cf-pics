import { defineConfig } from "cloudflare";

export default defineConfig({
  name: "cf-pics",
  main: "src/worker.mjs",
  compatibility_date: "2026-12-23",
  workers_dev: false,
  observability: {
    enabled: true,
    logs: {
      enabled: true,
      invocation_logs: true,
      persist: true,
      head_sampling_rate: 1,
    },
    traces: {
      enabled: true,
      persist: true,
      head_sampling_rate: 1,
    },
  },
  assets: {
    directory: "./public",
    binding: "ASSETS",
    html_handling: "auto-trailing-slash",
    not_found_handling: "single-page-application",
    run_worker_first: ["/api/*"],
  },
  routes: [
    {
      pattern: "pics.example.com",
      custom_domain: true,
    },
  ],
  vars: {
    CDN_BASE_URL: "https://i.example.com",
    ACCESS_TEAM_DOMAIN: "https://your-team.cloudflareaccess.com",
    ACCESS_AUD: "YOUR_CLOUDFLARE_ACCESS_AUD",
  },
  r2_buckets: [
    {
      binding: "BUCKET",
      bucket_name: "cf-pics",
    },
  ],
  d1_databases: [
    {
      binding: "DB",
      database_name: "cf-pics",
      database_id: "YOUR_D1_DATABASE_ID",
    },
  ],
});
