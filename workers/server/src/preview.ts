/**
 * The link preview of the Portal's address: what Telegram, Slack and the like
 * show when it is shared. Their crawlers cannot sign in, so all they would ever
 * see at "/" is the hub's sign-in page, which carries no preview tags. They are
 * answered here instead, with a page of their own, which also spares the hub the
 * sign-in it would otherwise start for every crawl. It says what the project is
 * and nothing about this deployment.
 */
import { ICON_LINKS } from "./icons";

/** Link-preview crawlers, by the names they send. */
const CRAWLER =
  /TelegramBot|Slackbot|Discordbot|WhatsApp|facebookexternalhit|Twitterbot|LinkedInBot|SkypeUriPreview|Mastodon/i;

export const PREVIEW_IMAGE = "/og.png";
export const PREVIEW_IMAGE_SIZE = { width: 1200, height: 630 };

const TITLE = "OpenSesame";
const DESCRIPTION =
  "Knock to open. Authenticated devices open short, kernel-timed firewall leases; everything else stays closed.";

export function isCrawler(request: Request): boolean {
  return CRAWLER.test(request.headers.get("User-Agent") ?? "");
}

const attr = (s: string) =>
  s.replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );

/** The preview tags for `origin`. The image address must be absolute. */
function tags(origin: string): string {
  const image = attr(origin + PREVIEW_IMAGE);
  const { width, height } = PREVIEW_IMAGE_SIZE;
  return `<meta name="description" content="${attr(DESCRIPTION)}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${TITLE}">
<meta property="og:title" content="${TITLE}">
<meta property="og:description" content="${attr(DESCRIPTION)}">
<meta property="og:url" content="${attr(origin)}/">
<meta property="og:image" content="${image}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="${width}">
<meta property="og:image:height" content="${height}">
<meta property="og:image:alt" content="OpenSesame: knock to open.">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${TITLE}">
<meta name="twitter:description" content="${attr(DESCRIPTION)}">
<meta name="twitter:image" content="${image}">
`;
}

/** The card page for `origin`, for a crawler that names itself. */
export function previewPage(origin: string): Response {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${TITLE}</title>
${ICON_LINKS}
${tags(origin)}</head>
<body>
<h1>${TITLE}</h1>
<p>${attr(DESCRIPTION)}</p>
</body>
</html>
`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      // Revalidated every time, and keyed on who is asking: the same address
      // answers a person with the sign-in page.
      "Cache-Control": "public, max-age=0, must-revalidate",
      Vary: "User-Agent",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/**
 * The sign-in page with the preview tags in its head. A link-preview fetcher
 * that does not name itself still reads the same card from the page it is
 * given, so the preview does not hinge on recognising the crawler.
 */
export async function withPreview(
  response: Response,
  origin: string,
): Promise<Response> {
  if (!response.headers.get("Content-Type")?.includes("text/html"))
    return response;
  const html = await response.text();
  const at = html.indexOf("</head>");
  const headers = new Headers(response.headers);
  headers.delete("Content-Length");
  return new Response(
    at < 0 ? html : html.slice(0, at) + tags(origin) + html.slice(at),
    { status: response.status, statusText: response.statusText, headers },
  );
}
