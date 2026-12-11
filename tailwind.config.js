module.exports = {
  // Handlers emit a few class strings from Go (toasts, badges); scanning them
  // keeps those utilities in the build too. Exclude _test.go: Tailwind's
  // scanner treats any bracketed text as a candidate arbitrary-value class,
  // so Go slice syntax like s[start:end] in test fixtures was compiling into
  // bogus rules (e.g. .\[start\:end\]{start:end}).
  // Class names assembled at runtime (e.g. channels.go text-%s-300) are
  // neither compiled nor guarded; write both variants literally somewhere if
  // you add one.
  content: [
    "./internal/web/templates/**/*.html",
    "./internal/web/handlers/*.go",
    "!./internal/web/handlers/*_test.go",
    "./internal/web/*.go",
    "!./internal/web/*_test.go",
  ],
  theme: { extend: {} },
  plugins: [],
};
