import test from 'node:test'
import assert from 'node:assert/strict'
import { normalizeAndValidateDomain, buildVirusTotalReportUrl } from './domainValidation.js'

test('accepts and normalizes valid domains, subdomains, and URLs', () => {
  assert.deepEqual(normalizeAndValidateDomain('example.com'), {
    valid: true,
    domain: 'example.com',
    error: null,
  })
  assert.deepEqual(normalizeAndValidateDomain('https://www.Example.COM:8443/login?token=abc'), {
    valid: true,
    domain: 'example.com',
    error: null,
  })
  assert.deepEqual(normalizeAndValidateDomain('subdomain.example.com'), {
    valid: true,
    domain: 'subdomain.example.com',
    error: null,
  })
})

test('rejects empty, invalid, and non-HTTP schemes', () => {
  for (const bad of ['', '   ', 'notadomain', 'bad domain.com', 'ftp://example.com', '123.456']) {
    const res = normalizeAndValidateDomain(bad)
    assert.equal(res.valid, false, `Expected invalid for ${bad}`)
  }
})

test('rejects localhost, internal hostnames, and IP literals', () => {
  for (const blocked of ['localhost', 'http://localhost:8080', '127.0.0.1', '192.168.1.1', '10.0.0.1', '[::1]', 'app.internal', 'box.local']) {
    const res = normalizeAndValidateDomain(blocked)
    assert.equal(res.valid, false, `Expected blocked for ${blocked}`)
  }
})

test('buildVirusTotalReportUrl builds safe official VirusTotal GUI URLs only for valid domains', () => {
  assert.equal(
    buildVirusTotalReportUrl('https://www.example.com/path'),
    'https://www.virustotal.com/gui/domain/example.com'
  )
  assert.equal(buildVirusTotalReportUrl('127.0.0.1'), null)
  assert.equal(buildVirusTotalReportUrl('localhost'), null)
})
