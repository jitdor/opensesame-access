/**
 * The links that give every page OpenSesame's own icons and install manifest.
 * The sign-in page (rendered by telegram-qr-signin) takes them through
 * `branding.headHtml`: it is the first page a signed-out visitor sees, so it is
 * what "Add to Home screen" captures, and the library draws its own tab icon only
 * when the app supplies none. public/index.html carries the same links by hand (a
 * test keeps them in step).
 */
export const ICON_LINKS = [
  `<link rel="icon" href="/favicon.svg" type="image/svg+xml">`,
  `<link rel="icon" href="/icon-192.png" type="image/png" sizes="192x192">`,
  `<link rel="apple-touch-icon" href="/apple-touch-icon.png">`,
  `<link rel="manifest" href="/manifest.webmanifest">`,
].join("\n");

/**
 * What an installing browser fetches without signing in: the manifest and every
 * icon it names. They say nothing about a deployment, and behind the sign-in they
 * would redirect or be refused and the install would fall back to a letter tile.
 */
export const PUBLIC_ASSETS: Record<string, string> = {
  "/manifest.webmanifest": "application/manifest+json; charset=utf-8",
  "/favicon.svg": "image/svg+xml",
  "/icon-192.png": "image/png",
  "/icon-512.png": "image/png",
  "/icon-maskable-512.png": "image/png",
  "/apple-touch-icon.png": "image/png",
};
