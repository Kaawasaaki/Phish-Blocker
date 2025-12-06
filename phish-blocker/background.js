//Heuristic Engine
export async function writeLog(message) {
  const timestamp = new Date().toISOString();
  const entry = `[${timestamp}] ${message}\n`;
  console.log(entry);
  const result = await browser.storage.local.get('logs');
  const logs = result.logs || [];
  logs.push(entry);
  await browser.storage.local.set({ logs });
}

export async function getLog() {
  const result = await browser.storage.local.get('logs');
  return (result.logs || []).join('\n');
}
export async function clearLogs() {
  await browser.storage.local.remove('logs');
}
let knownHashes = [];
let safeDomains = [];

fetch(chrome.runtime.getURL("hash.json"))
  .then(response => response.json())
  .then(data => {
    knownHashes = data;
    console.log("Loaded known hashes:", knownHashes);
});
fetch(chrome.runtime.getURL("top10k.json"))
  .then(response => response.json())
  .then(data => {
    safeDomains = data;
    console.log("Loaded top10k:", safeDomains);
});

const phishingHeuristics = {
  // Check for suspicious URL patterns
  checkUrlPatterns: (url) => {
    writeLog(`Checking ${url} for suspicious patterns`)
      const suspiciousPatterns = [
          /^(?:https?:\/\/)?(?:[a-zA-Z0-9-]+\.){3,}[a-zA-Z]{2,}(?:\/|$)/, // Multiple subdomains
          /^(?:https?:\/\/)?(?:www\.)?(login|secure|account|signin|update|verify|banking)[\w-]*\.[a-zA-Z0-9-]+\.(com|net|org)(?:\/|$)/i, // Suspicious TLD combinations
          /^(?:https?:\/\/)?(?:www\.)?[\w.-]+\.(tk|ml|ga|cf|gq|xyz|top|click|work|info|online|buzz|fit|space|sbs|casa|cam|cyou)(?:\/|$)/i, //Cheap and commonly abused domains
          /^(?:https?:\/\/)?(?:www\.)?[a-zA-Z0-9-]+\.(com|net|org)\/.*(login|signin|verify|account|secure|update)[\w-]*\/?/i, // Common phishing paths
          /^(?:https?:\/\/)?(?:www\.)?[a-zA-Z0-9-]+\.(com|net|org)\?.*(password|login|account|secure|verify|user)=/i,
          /\bhttps?:\/\/(?!(127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)(\d{1,3}\.){3}\d{1,3}(?=[:\/])\b/gi, // Using Raw Ip instead of domain
          /^(?:https?:\/\/)?(?:www\.)?[a-zA-Z0-9-]+\.(com|net|org)\?.*(reward|award|lottery|win|prize|gift)/i // Common scam keywords
      ];

      return suspiciousPatterns.some(pattern => pattern.test(url));
  },

  // Check for suspicious domain names
  checkDomainName: (url) => {
    writeLog(`Checking ${url} for typosquatting`)
      const hostURL = new URL(url).hostname;
      //const domain = parse(hostURL)
      const domain = hostURL;
      const bankingDomains = [
        'paypal', 'chase', 'bankofamerica', 'wellsfargo', 'citi', 'capitalone',
        'hsbc', 'usbank', 'tdbank', 'bmo', 'ally', 'americanexpress', 'boa',
        'discover', 'santander', 'barclays', 'natwest', 'revolut', 'monzo',
        'bncr', 'ing', 'rbc', 'scotiabank', 'creditonebank', 'sofi',
        'onlinesbi', 'icicibank', 'canarabank', 'bankofbaroda', 'bankofmaharashtra',
        'bankofindia', 'iob', 'unionbankofindia', 'pnbindia', 'axisbank', 'hdfcbank',
        'cityunionbank', 'idfcfirstbank'
      ];
      const shoppingDomains = [
        'amazon', 'ebay', 'aliexpress', 'walmart', 'etsy', 'target',
        'bestbuy', 'shopify', 'flipkart', 'rakuten', 'mercadolibre',
        'shein', 'temu', 'wayfair', 'zalando', 'asos', 'overstock',
        'newegg', 'wish', 'samsung', 'apple'
      ];
      const devAuthDomains = [
        'github', 'gitlab', 'bitbucket', 'auth0', 'okta', 'firebase',
        'microsoft', 'google', 'appleid', 'login', 'signin', 'identity',
        'oauth', 'passport', 'keycloak'
      ];
      const mobileDomains = [
        'verizon', 'att', 'tmobile', 'sprint', 'vodafone', 'orange',
        'telefonica', 'rogers', 'bell', 'telus', 'jio', 'airtel',
        'o2', 'mtc', 'mtn', 'safaricom', 'du', 'etisalat'
      ];
      
      const allSensitiveBrands = [
        ...bankingDomains,
        ...shoppingDomains,
        ...devAuthDomains,
        ...mobileDomains
      ];
      // Check for typosquatting
      return allSensitiveBrands.some(brand => {
          const distance = levenshteinDistance(domain, brand);
          return distance <= 3 && domain !== brand;
      });
  },

  // Check for HTTPS usage
  checkHttps: (url) => {
      return !url.startsWith('https://');
  },

  // Check for suspicious form fields
  checkFormFields: (details) => {
    writeLog(`Checking ${details.url} for suspicious forms`)
      const suspiciousFields = ['password', 'creditcard', 'ssn', 'socialsecurity'];
      return details.requestBody && 
             details.requestBody.formData && 
             Object.keys(details.requestBody.formData).some(field => 
                 suspiciousFields.some(suspicious => field.toLowerCase().includes(suspicious))
             );
  },

  checkLength: (url) => {
    const host = new URL(url).hostname;
    if(host.length >= 20 ){
        return true;
    } else{
        return false;
    }
  },

  checkEntropy: (url) => {
    const URL_PART_WEIGHTS = {hostname: 1.5, pathname: 2.0, search: 1.5};
    writeLog(`Checking ${url} for url entropy with weighted parts`);

    function shannonEntropy(text) {
        // Optional: Convert to lowercase for case-insensitive entropy
        const cleanText = text.toLowerCase();
        const map = {};
        for (let char of cleanText) {
            map[char] = (map[char] || 0) + 1;
        }

        const len = cleanText.length;
        if (len === 0) return 0; // Handle empty string to avoid log(0) issues

        let entropy = 0;
        for (let char in map) {
            const p = map[char] / len;
            // Handle p = 0 specifically for log2(p) to avoid NaN, although p should not be 0 here
            // p * Math.log2(p) where p=0 is commonly defined as 0 in information theory
            entropy -= p * Math.log2(p);
        }
        return entropy;
    }

    try {
        const u = new URL(url);

        let totalWeightedEntropy = 0;

        // Hostname contribution
        const hostnameClean = u.hostname.replace(/[^a-zA-Z0-9]/g, '');
        const hostnameEntropy = shannonEntropy(hostnameClean);
        totalWeightedEntropy += hostnameEntropy * URL_PART_WEIGHTS.hostname;
        writeLog(`  Hostname entropy: ${hostnameEntropy.toFixed(2)} (Weighted: ${(hostnameEntropy * URL_PART_WEIGHTS.hostname).toFixed(2)})`);


        // Pathname contribution
        const pathnameClean = u.pathname.replace(/[^a-zA-Z0-9]/g, '');
        const pathnameEntropy = shannonEntropy(pathnameClean);
        totalWeightedEntropy += pathnameEntropy * URL_PART_WEIGHTS.pathname;
        writeLog(`  Pathname entropy: ${pathnameEntropy.toFixed(2)} (Weighted: ${(pathnameEntropy * URL_PART_WEIGHTS.pathname).toFixed(2)})`);


        // Search (query parameters) contribution
        const searchClean = u.search.replace(/[^a-zA-Z0-9]/g, '');
        const searchEntropy = shannonEntropy(searchClean);
        totalWeightedEntropy += searchEntropy * URL_PART_WEIGHTS.search;
        writeLog(`  Search entropy: ${searchEntropy.toFixed(2)} (Weighted: ${(searchEntropy * URL_PART_WEIGHTS.search).toFixed(2)})`);


        return totalWeightedEntropy;

    } catch (e) {
        console.error("Invalid URL in checkEntropy:", e);
        return 0;
    }
}
};

// Levenshtein distance implementation for typo detection
function levenshteinDistance(a, b) {
  const matrix = Array(b.length + 1).fill(null).map(() => Array(a.length + 1).fill(null));

  for (let i = 0; i <= a.length; i++) matrix[0][i] = i;
  for (let j = 0; j <= b.length; j++) matrix[j][0] = j;

  for (let j = 1; j <= b.length; j++) {
      for (let i = 1; i <= a.length; i++) {
          const substitutionCost = a[i - 1] === b[j - 1] ? 0 : 1;
          matrix[j][i] = Math.min(
              matrix[j][i - 1] + 1,
              matrix[j - 1][i] + 1,
              matrix[j - 1][i - 1] + substitutionCost
          );
      }
  }
  return matrix[b.length][a.length];
}

// Hash similarity function
function comparator(hash1, hash2, thold) {
  if (hash1.length !== hash2.length || !hash1.startsWith('NT') || !hash2.startsWith('NT')) return false;
  let distance = 0;
  for (let i = 2; i < hash1.length; i++) {
    if (hash1[i] !== hash2[i]) distance++;
    if (distance >= thold) return false;
  }
  return true;
}
function comparatorNum(hash1, hash2) {
  if (hash1.length !== hash2.length || !hash1.startsWith('NT') || !hash2.startsWith('NT')) return false;
  let distance = 0;
  for (let i = 2; i < hash1.length; i++) {
    if (hash1[i] !== hash2[i]) distance++;
  }
  return distance;
}


// Main phishing detection function
function isPhishingAttempt(details) {
  const url = details.url;
  let score = 0;
  let reasons = [];
  const entropy = phishingHeuristics.checkEntropy(url);

  if (phishingHeuristics.checkUrlPatterns(url)) {
      score += 2;
      reasons.push('Suspicious URL pattern detected');
      writeLog(`Suspicious URL pattern detected: ${url}`);
  }

  if (phishingHeuristics.checkDomainName(url)) {
      score += 3;
      reasons.push('Suspicious domain name detected (possible typosquatting)');
      writeLog(`Suspicious domain name detected (possible typosquatting): ${url}`);
  }

  if (phishingHeuristics.checkHttps(url)) {
      score += 1;
      reasons.push('Connection not using HTTPS');
      writeLog(`Connection not using HTTPS: ${url}`);
  }

  if (phishingHeuristics.checkFormFields(details)) {
      score += 2;
      reasons.push('Suspicious form fields detected');
      writeLog(`Suspicious form fields detected: ${url}`);
  }

  if (entropy > 11 && entropy < 13){
    score += 1;
    reasons.push('Elevated entropy in URL');
    writeLog(`Elevated entropy in URL: ${url}`);
  }

  if (entropy >= 13) {
    score += 2;
    reasons.push('High entropy in URL');
    writeLog(`High entropy in URL: ${url}`);
  }
  console.log(`entropy: ${entropy}`)
  if (phishingHeuristics.checkLength(url)){
    score+=1;
    reasons.push('Long hostname');
    writeLog(`Long Hostname in URL: ${url}`);
  }
  if (!(safeDomains.some(domain => url === domain || url.endsWith(`.${domain}`)))) {
    score+=3;
    reasons.push('URL not recognised');
    writeLog(`URL not recognised: ${url}`);
  }

  writeLog(`Final score for ${url}: ${score}`);

  return {
      isPhishing: score >= 3,
      isHardBlock: score >= 6, // Hard block for very suspicious sites
      score,
      reasons
  };
}

// Listen for web requests
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {

      if (details.type !== 'main_frame' || details.frameId !== 0 || details.tabId === -1) {
        return;
      }

      // Skip if the request is for our block page
      if (details.url.includes('block.html')) {
          return;
      }
      const hostname = new URL(details.url).hostname;
      if (safeDomains.some(domain => hostname === domain || hostname.endsWith(`.${domain}`))) {
        console.log('safe:', hostname);
        return;
      }

      console.log(new URL(details.url).hostname);

      const result = isPhishingAttempt(details);
      if (result.isPhishing) {
          console.log('Phishing attempt detected:', result.reasons);
          console.log('URL:', details.url);
          
          // Create the block page URL
          const blockUrl = `${chrome.runtime.getURL('block.html')}?type=${result.isHardBlock ? 'hard' : 'soft'}&reasons=${encodeURIComponent(JSON.stringify(result.reasons))}&url=${encodeURIComponent(details.url)}`;
          
          console.log('Redirecting to:', blockUrl);
          return { redirectUrl: blockUrl };
      }
  },
  { urls: ["<all_urls>"] },
  ["blocking"]
);
chrome.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
      if (details.type !== 'main_frame' || details.frameId !== 0 || details.tabId === -1) {
        return;
      }
      if (details.url.includes('block.html')) {
          return;
      }
      const hostname = new URL(details.url).hostname;
      if (safeDomains.some(domain => hostname === domain || hostname.endsWith(`.${domain}`))) {
        console.log('safe:', hostname);
        return;
      }
      if (new URL(details.url).hostname === 'phishing.testcategory.com') {
        const blockUrl = chrome.runtime.getURL('block.html') +
        `?type=hard&reason=${encodeURIComponent('Blocked test domain')}` +
        `&url=${encodeURIComponent(details.url)}`;
        return { redirectUrl: blockUrl };
      }
      const result = isPhishingAttempt(details);
      if (result.isPhishing) {
          console.log('Phishing attempt detected:', result.reasons);
          console.log('URL:', details.url);
          
          // Create the block page URL
          const blockUrl = `${chrome.runtime.getURL('block.html')}?type=${result.isHardBlock ? 'hard' : 'soft'}&reasons=${encodeURIComponent(JSON.stringify(result.reasons))}&url=${encodeURIComponent(details.url)}`;
          
          console.log('Redirecting to:', blockUrl);
          return { redirectUrl: blockUrl };
      }
  },
  { urls: ["<all_urls>"] },
  ["blocking", "requestHeaders"]
);

//Visual part
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg.type === "dom_hash") {
    const incomingHash = msg.hash;
    const currentDomain = (sender.tab.url);
    writeLog(`Recieved Hash from ${sender.tab.url}: ${msg.hash}, msg type: ${msg.type}`)
    for (const known of knownHashes) {
      writeLog(`Comparing\nincoming hash: ${incomingHash}\nexistng hash: ${known.hash}\nDistance:${comparatorNum(incomingHash, known.hash)}`)
      if (comparator(incomingHash, known.hash, 50)) {
        const knownDomain = new URL(known.link);
        if (currentDomain === knownDomain) {
          console.log(`Verified trusted site: ${known.site} (${currentDomain})`);
          return;
        } else {
          const reasons = ['tagged by visual model'];
          const blockUrl = browser.runtime.getURL('block.html') + `?type=soft&reasons=${encodeURIComponent(JSON.stringify(reasons))}&url=${encodeURIComponent(currentDomain)}`;
          console.log('Redirecting to:', blockUrl);
          browser.tabs.update(sender.tab.id, {url: blockUrl})
        }
      }
    }
  }
});