// content.js
function cleanDomString(dom) {
  return dom
    .replace(/\r\n/g, '\n')
    .replace(/[\u0000-\u001F\u007F]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function lshHash(input) {
  const SHINGLE_SIZE = 4;
  const NUM_HASHES = 128;
  const MAX_HASH = 2 ** 32 - 1;
  const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

  // Step 1: Shingle
  const shingles = [];
  for (let i = 0; i <= input.length - SHINGLE_SIZE; i++) {
    shingles.push(input.slice(i, i + SHINGLE_SIZE));
  }

  // Step 2: Deterministic hash function (simple FNV-1a variant)
  function hashFnv1a(str, seed = 0) {
    let hash = 2166136261 ^ seed;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return hash >>> 0;
  }

  // Step 3: MinHash Signature using multiple seeds
  const signature = new Array(NUM_HASHES).fill(MAX_HASH);
  for (let i = 0; i < NUM_HASHES; i++) {
    for (const shingle of shingles) {
      const h = hashFnv1a(shingle, i);
      if (h < signature[i]) signature[i] = h;
    }
  }

  // Step 4: Normalize each hash to 0–61 and encode as base62
  const encoded = signature.map(h => BASE62[h % 62]).join('');
  return 'NT' + encoded;
}

function hashDOM() {
  console.log("Script function running");
  const dom = cleanDomString(document.documentElement.outerHTML);
  const hash = lshHash(dom);
  console.log(hash)
  chrome.runtime.sendMessage({ type: "dom_hash", hash });
}

console.log("Script running");
hashDOM();
