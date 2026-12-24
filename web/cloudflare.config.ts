import { bindings, defineConfig, exports } from "cf/config";

// The operator console and the public site are one build deployed as two
// Workers (ADR 0011). The mode picks which: `cf deploy` is the console,
// `cf deploy --mode public` is the public site.
//
// No account IDs, zone names or routes live in this public file.

const shared = {
  entrypoint: "./workers/app.ts",
  compatibilityDate: "2026-10-01",
  compatibilityFlags: ["nodejs_compat"],
  observability: { enabled: true },
  // No workers.dev or preview URLs: they would bypass Cloudflare Access (docs/deploy/workers.md).
  workersDev: false,
  previewUrls: false,
  // Signed-out console sessions, one object per session id, deleted at expiry (docs/ui/console.md).
  // Both Workers were first deployed with this class, so both must keep declaring it: Cloudflare
  // refuses a deploy that leaves out a class it has already provisioned.
  exports: { SessionRevocations: exports.durableObject({ storage: "sqlite" }) },
};

export default defineConfig((ctx) => {
  switch (ctx.mode) {
    // The operator console. It serves every route and must stay behind Cloudflare Access.
    // Any FOILED_SURFACE other than "console" is treated as the public surface (fail closed).
    case "production":
    case "development":
      return {
        worker: {
          ...shared,
          name: "foiled-web",
          env: {
            FOILED_SURFACE: bindings.text("console"),
            // Calls the API Worker over a Service Binding (ADR 0009).
            API: bindings.worker({ worker: "foiled-api" }),
            SESSION_REVOCATIONS: bindings.durableObject({
              worker: "foiled-web",
              exportName: "SessionRevocations",
            }),
          },
        },
      };
    // Public exploit pages (#35). The Worker serves only the public allow-list in
    // app/lib/surface.ts and 404s everything else. There is no Access policy in front of
    // it, it calls only the unauthenticated /v0/public/ API routes, and it has no
    // SESSION_REVOCATIONS binding because it serves no console route.
    case "public":
      return {
        worker: {
          ...shared,
          name: "foiled-public",
          env: {
            FOILED_SURFACE: bindings.text("public"),
            // Public API reads send the visitor address with the secret PUBLIC_BINDING_SECRET
            // (same value as on foiled-api) so the API limits per visitor (#92).
            API: bindings.worker({ worker: "foiled-api" }),
            // Per-client limit (app/lib/rate-limit.ts): 120 requests a minute per
            // CF-Connecting-IP, then 429. The console has no binding.
            PUBLIC_RATE_LIMIT: bindings.rateLimit({
              namespace: "3501",
              simple: { limit: 120, period: 60 },
            }),
          },
        },
      };
    // A mistyped mode must not fall back to deploying the console.
    default:
      throw new Error(`Unknown mode "${ctx.mode}": use production, development or public.`);
  }
});
