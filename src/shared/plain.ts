// One plain sentence per website check: what could happen when it's missing or weak, told the way you'd
// tell a friend. Shown first on fix cards; the header name and the fix sit underneath.

export const PLAIN: Record<string, string> = {
  csp: "If someone sneaks a script onto this site, the browser will run it.",
  hsts: "On public wifi, someone could push visitors onto an unencrypted version of the site.",
  https: "Typing the plain address can leave visitors on a connection anyone nearby can read.",
  framing: "Another site could load this one invisibly and trick people into clicking.",
  cookies: "Login cookies could leak over plain connections or be read by scripts.",
  nosniff: "An uploaded file could be run as code instead of shown as a file.",
  referrer: "Full page addresses, which can hold private details, get sent to other sites.",
  permissions: "Embedded content could ask for the camera, mic or location.",
  coop: "A page this site opens in a popup can reach back and mess with it.",
  corp: "Other sites can pull this site’s files into their own pages.",
  coep: "The page can’t lock itself off from other sites’ files. Rarely matters.",
  leaks: "The server says exactly what software it runs, which tells attackers what to try.",
  xxss: "An old, retired header is still being sent. Harmless, but worth removing.",
};
