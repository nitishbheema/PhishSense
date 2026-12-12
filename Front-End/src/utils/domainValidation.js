const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/

/**
 * Normalizes a user-entered domain or URL (e.g., "https://www.example.com/path" -> "example.com")
 * and validates that it is a valid public domain name.
 * Rejects empty input, localhost, .local/.internal, IPv4/IPv6 literals, and malformed hostnames.
 */
export function normalizeAndValidateDomain(rawInput) {
  if (typeof rawInput !== 'string') {
    return { valid: false, domain: '', error: 'Please enter a domain name.' }
  }
  const trimmed = rawInput.trim()
  if (!trimmed) {
    return { valid: false, domain: '', error: 'Please enter a domain name (e.g., example.com).' }
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, domain: '', error: 'Domain name cannot contain spaces.' }
  }

  let candidate = trimmed
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`
  }

  let parsed
  try {
    parsed = new URL(candidate)
  } catch {
    return { valid: false, domain: '', error: 'Invalid domain format. Enter a domain such as example.com.' }
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, domain: '', error: 'Only HTTP/HTTPS URLs or bare domain names are supported.' }
  }

  let host = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '')
  if (host.startsWith('www.')) {
    host = host.slice(4)
  }

  if (!host || host.length > 253) {
    return { valid: false, domain: '', error: 'Invalid domain length.' }
  }

  if (
    host === 'localhost' ||
    host === 'localhost.localdomain' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa')
  ) {
    return { valid: false, domain: '', error: 'Localhost and internal hostnames cannot be scanned.' }
  }

  // Reject IPv4 and IPv6 literals (including private/loopback/link-local)
  if (host.includes(':') || host.startsWith('[') || IPV4_REGEX.test(host)) {
    return { valid: false, domain: '', error: 'Enter a public domain name (e.g., example.com). IP addresses are not accepted.' }
  }

  const labels = host.split('.')
  if (labels.length < 2) {
    return { valid: false, domain: '', error: 'Please enter a full domain name including TLD (e.g., example.com).' }
  }

  for (const label of labels) {
    if (!DOMAIN_LABEL_REGEX.test(label)) {
      return { valid: false, domain: '', error: 'Domain contains invalid characters or formatting.' }
    }
  }

  const tld = labels[labels.length - 1]
  if (tld.length < 2 || /^\d+$/.test(tld)) {
    return { valid: false, domain: '', error: 'Domain must end with a valid top-level domain.' }
  }

  return { valid: true, domain: host, error: null }
}

/**
 * Safely constructs the official VirusTotal GUI domain report URL from a validated domain.
 */
export function buildVirusTotalReportUrl(domain) {
  const check = normalizeAndValidateDomain(domain)
  if (!check.valid) return null
  return `https://www.virustotal.com/gui/domain/${encodeURIComponent(check.domain)}`
}
