import sitemap from "@astrojs/sitemap";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";

const repositoryUrl = "https://github.com/drslid/FirstBoot";

export default defineConfig({
  site: "https://drslid.github.io",
  base: "/FirstBoot",
  trailingSlash: "always",
  integrations: [
    sitemap(),
    starlight({
      title: "FirstBoot",
      description:
        "Turn a blank VPS into a locked-down, app-ready server. Guided installation, a private panel, CrowdSec, WireGuard and an MCP server.",
      logo: { src: "./src/assets/brand-mark.svg", alt: "FirstBoot" },
      favicon: "/favicon.svg",
      social: [{ icon: "github", label: "FirstBoot on GitHub", href: repositoryUrl }],
      editLink: { baseUrl: `${repositoryUrl}/edit/main/website/` },
      customCss: ["./src/styles/custom.css"],
      lastUpdated: true,
      locales: { root: { label: "English", lang: "en" } },
      head: [
        { tag: "meta", attrs: { name: "theme-color", content: "#0a100d" } },
        {
          tag: "meta",
          attrs: { property: "og:image", content: "https://drslid.github.io/FirstBoot/images/social-card.png" },
        },
        { tag: "meta", attrs: { name: "twitter:card", content: "summary_large_image" } },
      ],
      sidebar: [
        {
          label: "Getting started",
          items: [
            { label: "Overview", slug: "getting-started/overview" },
            { label: "Install on a VPS", slug: "getting-started/install" },
            { label: "The installer, step by step", slug: "getting-started/installer-steps" },
            { label: "First sign-in", slug: "getting-started/first-sign-in" },
            { label: "Try it on your computer", slug: "getting-started/try-it" },
          ],
        },
        {
          label: "Deploy apps",
          items: [
            { label: "All the guides", slug: "guides" },
            { label: "1. Your first app", slug: "guides/first-app" },
            { label: "2. A Compose file", slug: "guides/compose-file" },
            { label: "3. An image from a registry", slug: "guides/image" },
            { label: "4. From your laptop", slug: "guides/push-from-laptop" },
            { label: "5. On every push to GitHub", slug: "guides/github-actions" },
            { label: "6. A database", slug: "guides/database" },
            { label: "7. Variables and secrets", slug: "guides/secrets" },
            { label: "8. A domain for an app", slug: "guides/domain" },
            { label: "9. Update and roll back", slug: "guides/update-rollback" },
            { label: "10. Keep an app private", slug: "guides/private-app" },
            { label: "11. A port that is not web", slug: "guides/non-web-port" },
            { label: "12. Remove an app", slug: "guides/remove" },
            { label: "13. Send e-mail from an app", slug: "guides/email" },
          ],
        },
        {
          label: "Run the server",
          items: [
            { label: "The panel", slug: "operate/panel" },
            { label: "Devices and ad blocking", slug: "operate/devices-and-ad-blocking" },
            { label: "Domains and certificates", slug: "operate/domains-and-certificates" },
            { label: "Backups and restore", slug: "operate/backups" },
            { label: "Updates", slug: "operate/updates" },
            { label: "Alerts", slug: "operate/alerts" },
            { label: "Incidents and lockdown", slug: "operate/incidents" },
            { label: "AI assistants (MCP)", slug: "operate/mcp" },
          ],
        },
        {
          label: "Reference",
          items: [
            { label: "Command line", slug: "reference/cli" },
            { label: "Architecture", slug: "reference/architecture" },
            { label: "Security model", slug: "reference/security" },
            { label: "Profiles and memory", slug: "reference/profiles-and-memory" },
            { label: "Ports and network", slug: "reference/ports" },
            { label: "Files and paths", slug: "reference/files" },
            { label: "Stack definition", slug: "reference/stack-yml" },
            { label: "MCP tools and safety", slug: "reference/mcp" },
          ],
        },
        {
          label: "Project",
          items: [
            { label: "Comparison", slug: "project/comparison" },
            { label: "Status and scope", slug: "project/status" },
            { label: "Decisions and measurements", slug: "project/decisions" },
            { label: "Contributing", slug: "project/contributing" },
          ],
        },
      ],
    }),
  ],
});
