// Decode a compiled Bloom filter lazily on first lookup.
function decodeBloomBytes(bloom) {
  if (!bloom || bloom._bytes) return bloom?._bytes || null;
  const raw = atob(bloom.data);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  bloom._bytes = bytes;
  return bytes;
}

function bloomHashPair(text) {
  let h1 = 0x811c9dc5;
  let h2 = 5381;
  for (let i = 0; i < text.length; i++) {
    const byte = text.charCodeAt(i);
    if (byte > 0x7f) return null;
    h1 = Math.imul(h1 ^ byte, 0x01000193) >>> 0;
    h2 = (Math.imul(h2, 33) ^ byte) >>> 0;
  }
  return [h1 >>> 0, (h2 | 1) >>> 0];
}

function bloomHasHost(candidate, bloom) {
  const bytes = decodeBloomBytes(bloom);
  if (!bytes) return false;
  const pair = bloomHashPair(candidate);
  if (!pair) return false;
  const [h1, h2] = pair;
  const bits = bloom.bits;
  for (let i = 0; i < bloom.k; i++) {
    const bit = ((h1 + Math.imul(i, h2)) >>> 0) % bits;
    if ((bytes[bit >> 3] & (1 << (bit & 7))) === 0) return false;
  }
  return true;
}

// Look up the destination and its parent domains against either a sorted array or Bloom filter.
function isListedClickHost(hostname, indexOrBloom) {
  if (!indexOrBloom) return false;
  let candidate = hostname.toLowerCase().replace(/\.$/, "");
  if (Array.isArray(indexOrBloom)) {
    if (!indexOrBloom.length) return false;
    while (candidate.includes(".")) {
      let low = 0, high = indexOrBloom.length;
      while (low < high) {
        const mid = Math.floor((low + high) / 2);
        if (indexOrBloom[mid] < candidate) low = mid + 1;
        else high = mid;
      }
      if (indexOrBloom[low] === candidate) return true;
      candidate = candidate.slice(candidate.indexOf(".") + 1);
    }
    return false;
  }
  while (candidate.includes(".")) {
    if (bloomHasHost(candidate, indexOrBloom)) return true;
    candidate = candidate.slice(candidate.indexOf(".") + 1);
  }
  return false;
}

// Compare site boundaries using tldts and the Public Suffix List, including private tenants.
function misleadingLink(anchor, destination) {
  const label = (anchor.innerText ?? anchor.textContent).trim();
  if (!label || label.length > 512 || /\s/.test(label)) return null;
  const explicit = /^https?:\/\//i.test(label);
  if (!explicit && !/^www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#]|$)/i.test(label)) return null;
  try {
    const shown = new URL(explicit ? label : "https://" + label);
    const actual = destination || linkDestination(anchor.href).target;
    if (!["http:", "https:"].includes(actual.protocol)) return null;
    const site = host => tldts.getDomain(host, { allowPrivateDomains: true }) || host;
    if (site(shown.hostname) === site(actual.hostname)) return null;
    return { shown: shown.hostname, actual: actual.hostname };
  } catch { return null; }
}
