import { publicTLSCheck, publicTLSRateLimit, PublicTLSError } from '../../../../../src/public-tls.mjs';

export const runtime = 'nodejs';
export const maxDuration = 10;
const MAX_BODY = 1024;
const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };

function json(body, status, extraHeaders = {}) {
  return Response.json(body, { status, headers: { ...headers, ...extraHeaders } });
}

async function readInput(request) {
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    throw new PublicTLSError('invalid_request', 'Send a JSON body with the hostname field.', 400);
  }
  if (request.headers.get('sec-fetch-site') === 'cross-site') {
    throw new PublicTLSError('invalid_request', 'Cross-site requests are not supported.', 403);
  }
  if (Number(request.headers.get('content-length')) > MAX_BODY || !request.body) {
    throw new PublicTLSError('invalid_request', 'Request body is missing or too large.', 400);
  }
  const reader = request.body.getReader();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new PublicTLSError('invalid_request', 'Request body timed out.', 408)), 1000);
  });
  const chunks = [];
  let bytes = 0;
  try {
    for (;;) {
      const { value, done } = await Promise.race([reader.read(), timeout]);
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_BODY) throw new PublicTLSError('invalid_request', 'Request body is too large.', 400);
      chunks.push(value);
    }
    let value;
    try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { throw new PublicTLSError('invalid_request', 'Malformed JSON body.', 400); }
    if (typeof value?.hostname !== 'string' || Object.keys(value).length !== 1) {
      throw new PublicTLSError('invalid_request', 'Send only the hostname field.', 400);
    }
    return value.hostname;
  } finally {
    clearTimeout(timer);
    // Do not await cancellation of a stalled client stream.
    void reader.cancel().catch(() => {});
  }
}

export async function POST(request) {
  let release;
  try {
    // The Vercel-generated header is trusted only in its managed runtime.
    // Do not use arbitrary forwarded headers (fall back to a shared anonymous quota).
    const clientKey = process.env.VERCEL === '1' ? request.headers.get('x-vercel-forwarded-for') : null;
    release = publicTLSRateLimit(clientKey);
    const hostname = await readInput(request);
    const result = await publicTLSCheck(hostname);
    return json({ ok: true, result }, 200);
  } catch (error) {
    if (error instanceof PublicTLSError) {
      return json({ ok: false, code: error.code, error: error.message }, error.status,
        error.status === 429 ? { 'Retry-After': '60' } : {});
    }
    return json({ ok: false, code: 'unsupported_runtime', error: 'Public TLS checking is temporarily unavailable. Use the local pqready TLS command.' }, 503);
  } finally { release?.(); }
}
