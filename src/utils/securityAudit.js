export const SAMPLE_HAR = {
  log: {
    version: '1.2',
    entries: [
      {
        request: {
          method: 'POST',
          url: 'https://app.example-fintech.io/api/v1/auth/login',
          headers: [{ name: 'Content-Type', value: 'application/json' }],
        },
        response: {
          status: 200,
          headers: [
            { name: 'Strict-Transport-Security', value: 'max-age=31536000' },
            { name: 'X-Content-Type-Options', value: 'nosniff' },
          ],
        },
        time: 142,
      },
      {
        request: {
          method: 'GET',
          url: 'https://app.example-fintech.io/api/v1/users/profile?include_roles=true&debug=1',
          headers: [{ name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9...' }],
        },
        response: {
          status: 200,
          headers: [
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'X-Powered-By', value: 'Express' },
          ],
        },
        time: 88,
      },
      {
        request: {
          method: 'GET',
          url: 'https://app.example-fintech.io/api/v1/admin/users/export?format=csv',
          headers: [],
        },
        response: {
          status: 200,
          headers: [{ name: 'Cache-Control', value: 'public, max-age=3600' }],
        },
        time: 315,
      },
      {
        request: {
          method: 'DELETE',
          url: 'https://app.example-fintech.io/api/v1/orders/98421?force=true',
          headers: [{ name: 'Authorization', value: 'Bearer ...' }],
        },
        response: {
          status: 204,
          headers: [{ name: 'X-Content-Type-Options', value: 'nosniff' }],
        },
        time: 112,
      },
      {
        request: {
          method: 'POST',
          url: 'https://app.example-fintech.io/graphql',
          headers: [{ name: 'Authorization', value: 'Bearer ...' }],
        },
        response: {
          status: 200,
          headers: [
            { name: 'Content-Security-Policy', value: "default-src 'self'" },
            { name: 'Strict-Transport-Security', value: 'max-age=63072000' },
          ],
        },
        time: 95,
      },
      {
        request: {
          method: 'GET',
          url: 'http://legacy.example-fintech.io/api/internal/metrics?token=dev123',
          headers: [],
        },
        response: {
          status: 200,
          headers: [],
        },
        time: 64,
      },
    ],
  },
};

export const SAMPLE_JWT_WEAK =
  'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMDQyIiwiZW1haWwiOiJhZG1pbkBleGFtcGxlLmlvIiwicm9sZSI6InN1cGVyYWRtaW4ifQ.';

export const SAMPLE_JWT_VALID =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzkwMSIsIm5hbWUiOiJBYmhheSBOYWlrIiwic2NvcGUiOiJyZWFkOmFwaSIsImlhdCI6MTc5NjAwMDAwMCwiZXhwIjoxODk2MDAwMDAwfQ.signature_placeholder';

export function analyzeHarEntries(harJson) {
  const entries = harJson?.log?.entries || [];
  const seen = new Map();

  for (const entry of entries) {
    const req = entry?.request;
    const res = entry?.response;
    if (!req?.url) continue;

    let parsed;
    try {
      parsed = new URL(req.url);
    } catch {
      continue;
    }

    // Filter out obvious static assets so API surface stays crisp
    if (/\.(png|jpg|jpeg|gif|svg|css|woff2?|ico)$/i.test(parsed.pathname)) {
      continue;
    }

    const method = (req.method || 'GET').toUpperCase();
    const key = `${method} ${parsed.origin}${parsed.pathname}`;
    const resHeaders = Object.fromEntries(
      (res?.headers || []).map((h) => [h.name.toLowerCase(), h.value])
    );
    const reqHeaders = Object.fromEntries(
      (req.headers || []).map((h) => [h.name.toLowerCase(), h.value])
    );

    const findings = [];
    if (parsed.protocol === 'http:') {
      findings.push({ severity: 'high', text: 'Unencrypted HTTP transport detected' });
    }
    if (/admin|internal|debug|export/i.test(parsed.pathname + parsed.search)) {
      findings.push({ severity: 'high', text: 'Sensitive admin/internal/debug surface exposed' });
    }
    if (!reqHeaders.authorization && /admin|internal|users|orders/i.test(parsed.pathname)) {
      findings.push({ severity: 'high', text: 'Missing Authorization header on sensitive endpoint' });
    }
    if (resHeaders['access-control-allow-origin'] === '*') {
      findings.push({ severity: 'medium', text: 'Wildcard CORS (Access-Control-Allow-Origin: *)' });
    }
    if (resHeaders['x-powered-by']) {
      findings.push({ severity: 'low', text: `Server tech leaked via X-Powered-By: ${resHeaders['x-powered-by']}` });
    }
    if (/[?&](token|key|secret|password)=/i.test(parsed.search)) {
      findings.push({ severity: 'high', text: 'Credential/token passed in URL query string' });
    }
    if (!resHeaders['strict-transport-security']) {
      findings.push({ severity: 'low', text: 'Missing HSTS header' });
    }

    const maxSeverity = findings.some((f) => f.severity === 'high')
      ? 'high'
      : findings.some((f) => f.severity === 'medium')
        ? 'medium'
        : findings.length > 0
          ? 'low'
          : 'pass';

    if (!seen.has(key)) {
      seen.set(key, {
        id: key,
        method,
        origin: parsed.origin,
        path: parsed.pathname,
        queryParams: Array.from(parsed.searchParams.keys()),
        status: res?.status || 0,
        latencyMs: Math.round(entry.time || 0),
        hasAuth: Boolean(reqHeaders.authorization),
        findings,
        severity: maxSeverity,
      });
    }
  }

  return Array.from(seen.values());
}

function decodeBase64Url(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(str.length / 4) * 4, '=');
  return JSON.parse(atob(padded));
}

export function inspectJwtToken(token) {
  const parts = token.trim().split('.');
  if (parts.length < 2) {
    throw new Error('Invalid JWT format — expected header.payload.signature');
  }

  const header = decodeBase64Url(parts[0]);
  const payload = decodeBase64Url(parts[1]);
  const signaturePresent = Boolean(parts[2] && parts[2].length > 0);

  const warnings = [];
  if (!header.alg || String(header.alg).toLowerCase() === 'none') {
    warnings.push({ severity: 'high', text: 'Insecure algorithm "none" — token signature is not verified!' });
  }
  if (!signaturePresent) {
    warnings.push({ severity: 'high', text: 'Empty signature segment detected.' });
  }
  if (!payload.exp) {
    warnings.push({ severity: 'medium', text: 'Missing "exp" (expiration) claim — tokens never expire.' });
  } else if (payload.exp * 1000 < Date.now()) {
    warnings.push({ severity: 'medium', text: 'Token is expired according to "exp" claim.' });
  }
  if (payload.email || payload.password || payload.ssn) {
    warnings.push({ severity: 'low', text: 'Contains PII/sensitive claims inside unencrypted base64 payload.' });
  }

  return { header, payload, signaturePresent, warnings };
}
