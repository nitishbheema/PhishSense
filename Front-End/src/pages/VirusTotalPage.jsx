import { useState, useMemo } from 'react'
import {
  ShieldCheck, ShieldAlert, AlertTriangle, AlertCircle, CheckCircle2,
  Search, ExternalLink, Loader2, RefreshCw, ArrowUpDown, Clock, Globe, Info
} from 'lucide-react'
import { scanVirustotalDomain } from '../utils/api'
import { normalizeAndValidateDomain, buildVirusTotalReportUrl } from '../utils/domainValidation'

const PRESET_DOMAINS = ['example.com', 'google.com', 'github.com']

const CATEGORY_FILTERS = [
  { key: 'ALL', label: 'All' },
  { key: 'malicious', label: 'Malicious' },
  { key: 'suspicious', label: 'Suspicious' },
  { key: 'harmless', label: 'Harmless' },
  { key: 'undetected', label: 'Undetected' },
  { key: 'timeout', label: 'Timeout' },
]

const CATEGORY_BADGE = {
  malicious: 'bg-rose-100 text-rose-800 border-rose-200',
  suspicious: 'bg-amber-100 text-amber-800 border-amber-200',
  harmless: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  undetected: 'bg-slate-100 text-slate-600 border-slate-200',
  timeout: 'bg-slate-100 text-slate-500 border-slate-200',
}

const STATUS_DETAILS = {
  NOT_REQUESTED: {
    title: 'Lookup Not Requested',
    tone: 'bg-slate-50 border-slate-200 text-slate-700',
    icon: Info,
    fallbackMessage: 'The VirusTotal domain lookup was not requested.',
    canRetry: true,
  },
  NOT_CONFIGURED: {
    title: 'VirusTotal Not Configured',
    tone: 'bg-slate-50 border-slate-300 text-slate-800',
    icon: AlertCircle,
    fallbackMessage: 'VIRUSTOTAL_API_KEY is not configured on the PhishSense AI server.',
    canRetry: false,
  },
  NO_REPORT: {
    title: 'No Existing VirusTotal Report',
    tone: 'bg-amber-50 border-amber-200 text-amber-900',
    icon: AlertTriangle,
    fallbackMessage: 'VirusTotal does not currently have an existing domain analysis report for this domain. Missing reports do not mean a domain is safe.',
    canRetry: true,
  },
  RATE_LIMITED: {
    title: 'Rate Limit Reached',
    tone: 'bg-amber-50 border-amber-200 text-amber-900',
    icon: Clock,
    fallbackMessage: 'VirusTotal API rate limit reached. Please wait a moment and try again.',
    canRetry: true,
  },
  AUTH_FAILED: {
    title: 'Administrator Configuration Error',
    tone: 'bg-rose-50 border-rose-200 text-rose-900',
    icon: ShieldAlert,
    fallbackMessage: 'VirusTotal rejected the server authentication configuration. Please contact the administrator.',
    canRetry: false,
  },
  FORBIDDEN: {
    title: 'Provider Access Denied',
    tone: 'bg-rose-50 border-rose-200 text-rose-900',
    icon: ShieldAlert,
    fallbackMessage: 'VirusTotal denied access to this lookup or the configured API tier does not permit it.',
    canRetry: false,
  },
  TIMEOUT: {
    title: 'Lookup Timed Out',
    tone: 'bg-amber-50 border-amber-200 text-amber-900',
    icon: Clock,
    fallbackMessage: 'The VirusTotal lookup timed out before receiving a response. Please try again.',
    canRetry: true,
  },
  PROVIDER_ERROR: {
    title: 'Provider Unavailable',
    tone: 'bg-amber-50 border-amber-200 text-amber-900',
    icon: AlertTriangle,
    fallbackMessage: 'VirusTotal returned an unexpected error or is temporarily unreachable.',
    canRetry: true,
  },
  NETWORK_ERROR: {
    title: 'Network Error',
    tone: 'bg-rose-50 border-rose-200 text-rose-900',
    icon: AlertTriangle,
    fallbackMessage: 'Unable to reach the PhishSense backend server. Please check your connection and retry.',
    canRetry: true,
  },
}

function formatUtcTimestamp(iso) {
  if (!iso) return 'Unavailable'
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return String(iso)
  return dt.toUTCString()
}

export default function VirusTotalPage() {
  const [domainInput, setDomainInput] = useState('')
  const [validationError, setValidationError] = useState(null)
  const [loading, setLoading] = useState(false)
  const [report, setReport] = useState(null)
  const [engineSearch, setEngineSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('ALL')
  const [sortField, setSortField] = useState('category')
  const [sortDir, setSortDir] = useState('asc')

  const runLookup = async (rawDomain) => {
    const check = normalizeAndValidateDomain(rawDomain)
    if (!check.valid) {
      setValidationError(check.error)
      setReport(null)
      return
    }

    setValidationError(null)
    setLoading(true)
    setReport(null)
    setEngineSearch('')
    setCategoryFilter('ALL')

    try {
      const data = await scanVirustotalDomain(check.domain)
      setReport(data)
    } catch {
      setReport({
        status: 'NETWORK_ERROR',
        domain: check.domain,
        details: 'Unable to reach the PhishSense backend server.',
      })
    } finally {
      setLoading(false)
    }
  }

  const handleSubmit = (e) => {
    e?.preventDefault()
    runLookup(domainInput)
  }

  const toggleSort = (field) => {
    if (sortField === field) {
      setSortDir(prev => (prev === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortField(field)
      setSortDir('asc')
    }
  }

  const engines = useMemo(
    () => (Array.isArray(report?.engine_results) ? report.engine_results : []),
    [report]
  )

  const categoryCounts = useMemo(() => {
    const counts = { ALL: engines.length, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, timeout: 0 }
    for (const eng of engines) {
      const cat = (eng.category || 'undetected').toLowerCase()
      if (Object.prototype.hasOwnProperty.call(counts, cat)) {
        counts[cat] += 1
      }
    }
    return counts
  }, [engines])

  const filteredAndSortedEngines = useMemo(() => {
    const q = engineSearch.trim().toLowerCase()
    const filtered = engines.filter((eng) => {
      const cat = (eng.category || 'undetected').toLowerCase()
      if (categoryFilter !== 'ALL' && cat !== categoryFilter) return false
      if (!q) return true
      return (
        (eng.engine_name || '').toLowerCase().includes(q) ||
        (eng.result || '').toLowerCase().includes(q)
      )
    })

    const rank = { malicious: 0, suspicious: 1, harmless: 2, undetected: 3, timeout: 4 }
    return [...filtered].sort((a, b) => {
      let cmp
      if (sortField === 'engine_name') {
        cmp = (a.engine_name || '').localeCompare(b.engine_name || '')
      } else if (sortField === 'result') {
        cmp = (a.result || '').localeCompare(b.result || '')
      } else if (sortField === 'method') {
        cmp = (a.method || '').localeCompare(b.method || '')
      } else {
        const ra = rank[(a.category || 'undetected').toLowerCase()] ?? 99
        const rb = rank[(b.category || 'undetected').toLowerCase()] ?? 99
        cmp = ra - rb || (a.engine_name || '').localeCompare(b.engine_name || '')
      }
      return sortDir === 'asc' ? cmp : -cmp
    })
  }, [engines, engineSearch, categoryFilter, sortField, sortDir])

  const safeVtReportUrl = report?.domain ? buildVirusTotalReportUrl(report.domain) : null
  const votes = report?.total_votes || report?.votes || null
  const analysisDate = report?.last_analysis_date || report?.analysis_date || null
  const statusMeta = report?.status && report.status !== 'SUCCESS'
    ? (STATUS_DETAILS[report.status] || STATUS_DETAILS.PROVIDER_ERROR)
    : null

  return (
    <div className="min-h-[calc(100vh-64px)] bg-[#f8fafc] text-slate-900 py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-6xl mx-auto space-y-6">

        {/* Page Header */}
        <header className="space-y-2">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-white border border-slate-200 text-xs font-medium text-slate-700 shadow-xs">
            <ShieldCheck className="w-3.5 h-3.5 text-slate-900" />
            <span>Domain Reputation Lookup</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900">
            VirusTotal Domain Intelligence
          </h1>
          <p className="text-sm text-slate-600 max-w-3xl">
            Analyze domain reputation using security intelligence from VirusTotal and inspect findings reported by individual antivirus engines.
          </p>
        </header>

        {/* Search / Input Card */}
        <section className="human-card bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
          <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => {
                  setDomainInput(e.target.value)
                  if (validationError) setValidationError(null)
                }}
                placeholder="example.com"
                aria-label="Domain name"
                className="clean-input w-full pl-10 pr-4 py-2.5 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="btn-primary px-5 py-2.5 text-sm font-medium flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 shrink-0"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
              <span>{loading ? 'Analyzing Domain...' : 'Analyze Domain'}</span>
            </button>
          </form>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500">
            <span>
              Retrieves the <strong>latest available VirusTotal domain analysis report</strong> (cached up to 15 minutes). Supports bare domains, subdomains, or URLs without uploading query parameters.
            </span>
            <div className="flex items-center gap-1.5 flex-wrap">
              <span>Examples:</span>
              {PRESET_DOMAINS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    setDomainInput(preset)
                    setValidationError(null)
                  }}
                  className="px-2.5 py-1 rounded-md bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 font-mono text-[11px] cursor-pointer transition"
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>

          {validationError && (
            <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-800 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 text-rose-600" />
              <span>{validationError}</span>
            </div>
          )}
        </section>

        {/* Loading State */}
        {loading && (
          <div className="human-card bg-white border border-slate-200 rounded-xl p-10 text-center space-y-3">
            <Loader2 className="w-7 h-7 animate-spin text-slate-700 mx-auto" />
            <p className="text-sm font-medium text-slate-800">Querying VirusTotal domain intelligence...</p>
            <p className="text-xs text-slate-500">Fetching the latest vendor analysis summary and engine results.</p>
          </div>
        )}

        {/* Empty State */}
        {!loading && !report && !validationError && (
          <div className="human-card bg-white border border-slate-200 rounded-xl p-8 text-center space-y-2">
            <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
            <h2 className="text-sm font-semibold text-slate-900">Ready to inspect a domain</h2>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Enter a public domain such as <span className="font-mono text-slate-700">example.com</span> or <span className="font-mono text-slate-700">subdomain.example.com</span> to view vendor detections, reputation scores, and engine verdicts.
            </p>
          </div>
        )}

        {/* Non-Success Status State */}
        {!loading && statusMeta && (
          <div className={`human-card rounded-xl border p-5 space-y-3 ${statusMeta.tone}`}>
            <div className="flex items-start justify-between gap-3 flex-wrap">
              <div className="flex items-start gap-3">
                <statusMeta.icon className="w-5 h-5 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h2 className="text-sm font-bold">{statusMeta.title}</h2>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-white/70 border border-current/20">
                      {report.status}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed">
                    {report.details || statusMeta.fallbackMessage}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {statusMeta.canRetry && report?.domain && (
                  <button
                    type="button"
                    onClick={() => runLookup(report.domain)}
                    className="btn-secondary px-3 py-1.5 text-xs font-medium flex items-center gap-1.5 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Retry</span>
                  </button>
                )}
                {safeVtReportUrl && (
                  <a
                    href={safeVtReportUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-800 text-xs font-medium inline-flex items-center gap-1.5 hover:bg-slate-50"
                  >
                    <span>View Full Report on VirusTotal</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Successful VirusTotal Report Dashboard */}
        {!loading && report?.status === 'SUCCESS' && (
          <div className="space-y-5">

            {/* 1. 5 Summary Cards */}
            <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              <div className="human-card bg-white border border-rose-200 rounded-xl p-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-rose-700">Malicious</div>
                <div className="text-2xl font-bold font-mono text-rose-900 mt-1">{report.malicious ?? 0}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Vendor detections</div>
              </div>
              <div className="human-card bg-white border border-amber-200 rounded-xl p-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-700">Suspicious</div>
                <div className="text-2xl font-bold font-mono text-amber-900 mt-1">{report.suspicious ?? 0}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Flagged suspicious</div>
              </div>
              <div className="human-card bg-white border border-emerald-200 rounded-xl p-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-700">Harmless</div>
                <div className="text-2xl font-bold font-mono text-emerald-900 mt-1">{report.harmless ?? 0}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Classified benign</div>
              </div>
              <div className="human-card bg-white border border-slate-200 rounded-xl p-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-600">Undetected</div>
                <div className="text-2xl font-bold font-mono text-slate-900 mt-1">{report.undetected ?? 0}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">No verdict issued</div>
              </div>
              <div className="human-card bg-white border border-slate-200 rounded-xl p-4 col-span-2 sm:col-span-1">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-600">Total Engines</div>
                <div className="text-2xl font-bold font-mono text-slate-900 mt-1">{report.total_engines ?? engines.length}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">Returned in report</div>
              </div>
            </section>

            {/* 2. Domain Information Card */}
            <section className="human-card bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h2 className="text-base font-bold text-slate-900 font-mono">{report.domain}</h2>
                    {(report.malicious ?? 0) > 0 ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-rose-100 text-rose-800 border border-rose-200">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>Detections Reported</span>
                      </span>
                    ) : (report.suspicious ?? 0) > 0 ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-amber-100 text-amber-800 border border-amber-200">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>Suspicious Indicators</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-emerald-50 text-emerald-800 border border-emerald-200">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>0 Malicious Detections</span>
                      </span>
                    )}
                    {report.cached && (
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200">
                        CACHED (15M)
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-500">
                    Latest stored VirusTotal domain report — not a forced real-time rescan across all engines.
                  </p>
                </div>

                {safeVtReportUrl && (
                  <a
                    href={safeVtReportUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn-primary px-4 py-2 text-xs font-medium inline-flex items-center gap-2 shrink-0 self-start sm:self-auto"
                  >
                    <span>View Full Report on VirusTotal</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs pt-2 border-t border-slate-100">
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-[11px] text-slate-500">Last Analysis Timestamp (UTC)</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 break-words">
                    {formatUtcTimestamp(analysisDate)}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-[11px] text-slate-500">VirusTotal Reputation Score</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5">
                    {report.reputation !== null && report.reputation !== undefined ? report.reputation : 'Unavailable'}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-[11px] text-slate-500">Community Votes</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5">
                    {votes
                      ? `${votes.harmless ?? 0} harmless / ${votes.malicious ?? 0} malicious`
                      : 'Unavailable'}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-[11px] text-slate-500">Overall Scan Status</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5">
                    {report.status}
                  </div>
                </div>
              </div>

              {(report.malicious ?? 0) === 0 && (
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-600">
                  <strong>Note:</strong> Zero malicious detections do not guarantee a domain is safe.{' '}
                  <strong>Harmless</strong> means an engine explicitly classified the domain as benign, whereas{' '}
                  <strong>Undetected</strong> means the engine returned no classification.
                </div>
              )}
            </section>

            {/* 3. Detailed Antivirus Engine Results Table */}
            <section className="human-card bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Antivirus Engine Results ({filteredAndSortedEngines.length} of {engines.length})
                  </h3>
                  <p className="text-xs text-slate-500">
                    Search, filter by detection category, or sort vendor verdicts.
                  </p>
                </div>

                <div className="relative w-full md:w-72">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={engineSearch}
                    onChange={(e) => setEngineSearch(e.target.value)}
                    placeholder="Search antivirus engine..."
                    aria-label="Search antivirus engine"
                    className="clean-input w-full pl-8 pr-3 py-1.5 text-xs"
                  />
                </div>
              </div>

              {/* Category Filters */}
              <div className="flex flex-wrap items-center gap-1.5">
                {CATEGORY_FILTERS.map(({ key, label }) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setCategoryFilter(key)}
                    className={`px-2.5 py-1 rounded-lg border text-xs font-medium cursor-pointer transition ${
                      categoryFilter === key
                        ? 'bg-slate-900 text-white border-slate-900 font-semibold'
                        : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                    }`}
                  >
                    {label} ({categoryCounts[key] ?? 0})
                  </button>
                ))}
              </div>

              {/* Scrollable Responsive Table */}
              <div className="overflow-x-auto max-h-[460px] overflow-y-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 sticky top-0 z-10">
                    <tr>
                      <th className="px-3.5 py-2.5 font-semibold">
                        <button
                          type="button"
                          onClick={() => toggleSort('engine_name')}
                          className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer"
                        >
                          <span>Antivirus Engine</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="px-3.5 py-2.5 font-semibold">
                        <button
                          type="button"
                          onClick={() => toggleSort('category')}
                          className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer"
                        >
                          <span>Detection Category</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="px-3.5 py-2.5 font-semibold">
                        <button
                          type="button"
                          onClick={() => toggleSort('result')}
                          className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer"
                        >
                          <span>Result</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="px-3.5 py-2.5 font-semibold hidden sm:table-cell">
                        <button
                          type="button"
                          onClick={() => toggleSort('method')}
                          className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer"
                        >
                          <span>Method</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="px-3.5 py-2.5 font-semibold hidden md:table-cell">Version</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredAndSortedEngines.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                          No antivirus engine results match your search or category filter.
                        </td>
                      </tr>
                    ) : (
                      filteredAndSortedEngines.map((eng, idx) => {
                        const cat = (eng.category || 'undetected').toLowerCase()
                        const badgeCls = CATEGORY_BADGE[cat] || CATEGORY_BADGE.undetected
                        return (
                          <tr key={`${eng.engine_name}-${idx}`} className="hover:bg-slate-50/70">
                            <td className="px-3.5 py-2 font-medium text-slate-900">{eng.engine_name}</td>
                            <td className="px-3.5 py-2">
                              <span className={`text-[10px] font-mono font-semibold px-2 py-0.5 rounded border uppercase ${badgeCls}`}>
                                {cat}
                              </span>
                            </td>
                            <td className="px-3.5 py-2 font-mono text-slate-700">{eng.result || '—'}</td>
                            <td className="px-3.5 py-2 font-mono text-slate-500 hidden sm:table-cell">{eng.method || '—'}</td>
                            <td className="px-3.5 py-2 font-mono text-slate-500 hidden md:table-cell">{eng.engine_version || '—'}</td>
                          </tr>
                        )
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

      </div>
    </div>
  )
}
