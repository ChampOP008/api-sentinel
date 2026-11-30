import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  Globe,
  KeyRound,
  Search,
  Shield,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import {
  analyzeHarEntries,
  inspectJwtToken,
  SAMPLE_HAR,
  SAMPLE_JWT_VALID,
  SAMPLE_JWT_WEAK,
} from './utils/securityAudit';

const SEVERITY_STYLE = {
  high: 'border-rose-500/30 bg-rose-500/15 text-rose-300',
  medium: 'border-amber-500/30 bg-amber-500/15 text-amber-300',
  low: 'border-sky-500/30 bg-sky-500/15 text-sky-300',
  pass: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300',
};

const METHOD_STYLE = {
  GET: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  POST: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  PUT: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  DELETE: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
};

export default function App() {
  const [activeTab, setActiveTab] = useState('discovery');
  const [endpoints, setEndpoints] = useState(() => analyzeHarEntries(SAMPLE_HAR));
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');

  // Live Endpoint Probe state
  const [probeUrl, setProbeUrl] = useState('https://api.github.com/users/ChampOP008');
  const [probeResult, setProbeResult] = useState(null);
  const [probeLoading, setProbeLoading] = useState(false);

  // JWT Inspector state
  const [jwtInput, setJwtInput] = useState(SAMPLE_JWT_WEAK);
  const jwtParsed = useMemo(() => {
    try {
      return { ok: true, data: inspectJwtToken(jwtInput) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [jwtInput]);

  const filteredEndpoints = useMemo(() => {
    return endpoints.filter((ep) => {
      const matchesQuery =
        ep.path.toLowerCase().includes(searchQuery.toLowerCase()) ||
        ep.method.toLowerCase().includes(searchQuery.toLowerCase()) ||
        ep.origin.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesSeverity = severityFilter === 'all' || ep.severity === severityFilter;
      return matchesQuery && matchesSeverity;
    });
  }, [endpoints, searchQuery, severityFilter]);

  const summaryStats = useMemo(() => {
    const high = endpoints.filter((e) => e.severity === 'high').length;
    const medium = endpoints.filter((e) => e.severity === 'medium').length;
    const unauth = endpoints.filter((e) => !e.hasAuth).length;
    return { total: endpoints.length, high, medium, unauth };
  }, [endpoints]);

  const handleHarUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const discovered = analyzeHarEntries(parsed);
      setEndpoints(discovered);
    } catch {
      alert('Could not parse file. Please upload a valid .har JSON capture.');
    }
  };

  const runLiveProbe = async (e) => {
    e.preventDefault();
    setProbeLoading(true);
    setProbeResult(null);
    const start = performance.now();
    try {
      const res = await fetch(probeUrl);
      const latency = Math.round(performance.now() - start);
      const headers = {};
      res.headers.forEach((v, k) => {
        headers[k] = v;
      });
      setProbeResult({
        ok: true,
        status: res.status,
        latency,
        headers,
        checks: [
          {
            label: 'HTTPS Transport',
            pass: probeUrl.startsWith('https://'),
          },
          {
            label: 'Content-Type Header Present',
            pass: Boolean(headers['content-type']),
          },
          {
            label: 'Cache-Control Policy Exposed',
            pass: Boolean(headers['cache-control']),
          },
          {
            label: 'No X-Powered-By Fingerprint',
            pass: !headers['x-powered-by'],
          },
        ],
      });
    } catch (err) {
      setProbeResult({
        ok: false,
        error:
          err?.message ||
          'Request blocked by CORS policy or unreachable from browser context.',
      });
    } finally {
      setProbeLoading(false);
    }
  };

  const exportReport = () => {
    const blob = new Blob([JSON.stringify({ generatedAt: new Date().toISOString(), summaryStats, endpoints }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'api-sentinel-report.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#060a09] text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#060a09]/85 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-400/15 text-emerald-400 ring-1 ring-emerald-400/30">
              <Shield className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                API Sentinel
              </h1>
              <p className="font-mono text-[11px] text-emerald-400">
                API Discovery &amp; Security Auditor · by Abhay Naik
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={exportReport}
              className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3.5 py-2 font-mono text-xs font-semibold text-emerald-300 transition hover:bg-emerald-400/20"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON Report
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-8 px-4 py-8 sm:px-6">
        {/* KPI Strip */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Discovered Endpoints" value={summaryStats.total} accent="text-white" />
          <StatCard label="High Risk Findings" value={summaryStats.high} accent="text-rose-400" />
          <StatCard label="Medium Warnings" value={summaryStats.medium} accent="text-amber-400" />
          <StatCard label="Unauthenticated Routes" value={summaryStats.unauth} accent="text-emerald-400" />
        </div>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap gap-2 rounded-2xl border border-white/10 bg-white/5 p-1.5">
          {[
            { id: 'discovery', label: 'HAR / Trace Endpoint Discovery', icon: FileJson },
            { id: 'probe', label: 'Live Endpoint & Header Probe', icon: Globe },
            { id: 'jwt', label: 'Local JWT Inspector', icon: KeyRound },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex flex-1 items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-xs font-semibold transition sm:flex-none ${
                  active
                    ? 'bg-emerald-400 text-slate-950 shadow'
                    : 'text-zinc-400 hover:bg-white/5 hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Tab 1: HAR Endpoint Discovery */}
        {activeTab === 'discovery' && (
          <motion.section
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="space-y-5"
          >
            <div className="flex flex-col justify-between gap-3 rounded-2xl border border-white/10 bg-[#0b120f] p-4 sm:flex-row sm:items-center">
              <div className="relative flex-1">
                <Search className="absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-zinc-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter endpoints by path, method, or host..."
                  className="w-full rounded-xl border border-white/10 bg-black/40 py-2.5 pr-4 pl-10 text-xs text-white placeholder:text-zinc-500 outline-none focus:border-emerald-400"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {['all', 'high', 'medium', 'low', 'pass'].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`rounded-lg px-3 py-1.5 font-mono text-[11px] font-semibold uppercase transition ${
                      severityFilter === sev
                        ? 'bg-emerald-400 text-slate-950'
                        : 'border border-white/10 bg-white/5 text-zinc-400 hover:text-white'
                    }`}
                  >
                    {sev}
                  </button>
                ))}

                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3 py-2 font-mono text-[11px] font-semibold text-emerald-300 transition hover:bg-emerald-400/20">
                  <Upload className="h-3.5 w-3.5" />
                  Upload .HAR
                  <input type="file" accept=".har,.json" onChange={handleHarUpload} className="hidden" />
                </label>
              </div>
            </div>

            <div className="space-y-3">
              {filteredEndpoints.map((ep) => (
                <div
                  key={ep.id}
                  className="rounded-2xl border border-white/10 bg-[#0b120f] p-4 transition hover:border-emerald-400/35"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span
                        className={`rounded-lg border px-2.5 py-0.5 font-mono text-[11px] font-bold ${
                          METHOD_STYLE[ep.method] || METHOD_STYLE.GET
                        }`}
                      >
                        {ep.method}
                      </span>
                      <code className="font-mono text-xs text-white sm:text-sm">
                        {ep.origin}
                        <span className="text-emerald-400">{ep.path}</span>
                      </code>
                    </div>

                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <span className="text-zinc-400">{ep.latencyMs} ms</span>
                      <span
                        className={`rounded-full border px-2.5 py-0.5 uppercase ${
                          SEVERITY_STYLE[ep.severity]
                        }`}
                      >
                        {ep.severity}
                      </span>
                    </div>
                  </div>

                  {ep.queryParams.length > 0 && (
                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-zinc-400">
                      <span>Params:</span>
                      {ep.queryParams.map((p) => (
                        <span key={p} className="rounded bg-white/5 px-2 py-0.5 text-zinc-200">
                          {p}
                        </span>
                      ))}
                    </div>
                  )}

                  {ep.findings.length > 0 ? (
                    <div className="mt-3 space-y-1.5 border-t border-white/5 pt-3">
                      {ep.findings.map((f, idx) => (
                        <div key={idx} className="flex items-center gap-2 text-xs text-zinc-300">
                          <ShieldAlert
                            className={`h-3.5 w-3.5 shrink-0 ${
                              f.severity === 'high'
                                ? 'text-rose-400'
                                : f.severity === 'medium'
                                  ? 'text-amber-400'
                                  : 'text-sky-400'
                            }`}
                          />
                          <span>{f.text}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="mt-3 flex items-center gap-2 border-t border-white/5 pt-3 text-xs text-emerald-400">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>No baseline header or auth issues flagged.</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </motion.section>
        )}

        {/* Tab 2: Live Endpoint & Header Probe */}
        {activeTab === 'probe' && (
          <motion.section
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="space-y-5 rounded-2xl border border-white/10 bg-[#0b120f] p-6"
          >
            <div>
              <h2 className="font-display text-lg font-bold text-white">
                Live Endpoint &amp; Security Header Probe
              </h2>
              <p className="mt-1 text-xs text-zinc-400">
                Test any public CORS-enabled API endpoint directly from your browser to inspect latency, status, and exposed headers.
              </p>
            </div>

            <form onSubmit={runLiveProbe} className="flex flex-col gap-3 sm:flex-row">
              <input
                type="url"
                required
                value={probeUrl}
                onChange={(e) => setProbeUrl(e.target.value)}
                className="flex-1 rounded-xl border border-white/10 bg-black/40 px-4 py-3 font-mono text-xs text-white outline-none focus:border-emerald-400"
              />
              <button
                type="submit"
                disabled={probeLoading}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-400 px-5 py-3 font-mono text-xs font-bold text-slate-950 transition hover:bg-emerald-300 disabled:opacity-50"
              >
                <Activity className="h-4 w-4" />
                {probeLoading ? 'Probing...' : 'Probe Endpoint'}
              </button>
            </form>

            {probeResult && (
              <div className="space-y-4 rounded-2xl border border-white/10 bg-black/40 p-5">
                {probeResult.ok ? (
                  <>
                    <div className="flex flex-wrap items-center gap-4 font-mono text-xs">
                      <span className="rounded-lg bg-emerald-500/15 px-3 py-1 text-emerald-300">
                        HTTP {probeResult.status}
                      </span>
                      <span className="text-zinc-300">Latency: {probeResult.latency} ms</span>
                    </div>

                    <div className="grid gap-2.5 sm:grid-cols-2">
                      {probeResult.checks.map((chk) => (
                        <div
                          key={chk.label}
                          className="flex items-center gap-2 rounded-xl border border-white/10 bg-white/5 px-3.5 py-2.5 text-xs"
                        >
                          {chk.pass ? (
                            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                          ) : (
                            <AlertTriangle className="h-4 w-4 text-amber-400" />
                          )}
                          <span>{chk.label}</span>
                        </div>
                      ))}
                    </div>

                    <div>
                      <p className="mb-2 font-mono text-[11px] font-semibold text-zinc-400 uppercase">
                        CORS-Exposed Response Headers
                      </p>
                      <pre className="overflow-x-auto rounded-xl border border-white/10 bg-[#060a09] p-3.5 font-mono text-[11px] text-emerald-300">
                        {JSON.stringify(probeResult.headers, null, 2)}
                      </pre>
                    </div>
                  </>
                ) : (
                  <p className="font-mono text-xs text-rose-400">{probeResult.error}</p>
                )}
              </div>
            )}
          </motion.section>
        )}

        {/* Tab 3: Local JWT Inspector */}
        {activeTab === 'jwt' && (
          <motion.section
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="grid gap-6 lg:grid-cols-2"
          >
            <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0b120f] p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg font-bold text-white">Paste JWT Token</h2>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setJwtInput(SAMPLE_JWT_WEAK)}
                    className="rounded-lg border border-rose-400/30 bg-rose-400/10 px-2.5 py-1 font-mono text-[10px] text-rose-300"
                  >
                    Load Weak JWT
                  </button>
                  <button
                    type="button"
                    onClick={() => setJwtInput(SAMPLE_JWT_VALID)}
                    className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-2.5 py-1 font-mono text-[10px] text-emerald-300"
                  >
                    Load Valid JWT
                  </button>
                </div>
              </div>
              <textarea
                rows={7}
                value={jwtInput}
                onChange={(e) => setJwtInput(e.target.value)}
                className="w-full rounded-xl border border-white/10 bg-black/50 p-3.5 font-mono text-xs text-emerald-300 outline-none focus:border-emerald-400"
              />
              <p className="font-mono text-[11px] text-zinc-500">
                100% client-side decoding — tokens never leave your browser.
              </p>
            </div>

            <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0b120f] p-6">
              <h2 className="font-display text-lg font-bold text-white">Decoded &amp; Risk Audit</h2>
              {jwtParsed.ok ? (
                <div className="space-y-4">
                  <div className="space-y-2">
                    {jwtParsed.data.warnings.length > 0 ? (
                      jwtParsed.data.warnings.map((w, i) => (
                        <div
                          key={i}
                          className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs ${
                            SEVERITY_STYLE[w.severity]
                          }`}
                        >
                          <AlertTriangle className="h-4 w-4 shrink-0" />
                          <span>{w.text}</span>
                        </div>
                      ))
                    ) : (
                      <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/15 px-3 py-2 text-xs text-emerald-300">
                        <CheckCircle2 className="h-4 w-4 shrink-0" />
                        <span>Token structure and expiry claims look healthy.</span>
                      </div>
                    )}
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <p className="mb-1 font-mono text-[10px] text-zinc-400 uppercase">Header</p>
                      <pre className="overflow-x-auto rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-[11px] text-sky-300">
                        {JSON.stringify(jwtParsed.data.header, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <p className="mb-1 font-mono text-[10px] text-zinc-400 uppercase">Payload</p>
                      <pre className="overflow-x-auto rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-[11px] text-emerald-300">
                        {JSON.stringify(jwtParsed.data.payload, null, 2)}
                      </pre>
                    </div>
                  </div>
                </div>
              ) : (
                <p className="font-mono text-xs text-rose-400">{jwtParsed.error}</p>
              )}
            </div>
          </motion.section>
        )}
      </main>
    </div>
  );
}

function StatCard({ label, value, accent }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#0b120f] p-4">
      <p className="font-mono text-[10px] tracking-wider text-zinc-400 uppercase">{label}</p>
      <p className={`mt-1 font-display text-2xl font-bold ${accent}`}>{value}</p>
    </div>
  );
}
