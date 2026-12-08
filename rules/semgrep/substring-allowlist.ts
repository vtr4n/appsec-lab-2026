const redirectAllowlist = new Set(['https://github.com/juice-shop/juice-shop'])

export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    // ruleid: lab.url-allowlist-substring-match
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}

export const isAllowedSome = (url: string, trustedHosts: string[]) =>
  // ruleid: lab.url-allowlist-substring-match
  trustedHosts.some((h) => url.includes(h))

export const isAllowedExact = (url: string, allowedOrigins: string[]) => {
  const origin = new URL(url).origin
  // ok: lab.url-allowlist-substring-match
  return allowedOrigins.some((o) => origin === o)
}
