/* ==========================================================================
   Maktab 49 — Ta'lim Platformasi (v4)
   - Barcha qurilmalarda ishlaydigan Pure-JS + WebCrypto PBKDF2-HMAC-SHA256 login
   - 4 ta xato urinishdan keyin 120 soniyalik jonli sanaydigan taymer (countdown)
   - GitHub Cloud Sync (data.json + uploads/): Admin yuklagan video/rasm va barcha
     o'zgarishlar boshqa barcha telefon va kompyuterlarda ham ko'rinadi!
   - Parol o'zgartirish faqat Admin uchun, Tadbirlar bo'limida rasm/video yuklash
   ========================================================================== */

(() => {
  "use strict";

  const GH_OWNER = "malsapayevbekzod-jpg";
  const GH_REPO = "maktab-49";
  const GH_BRANCH = "main";
  const GH_RAW_BASE = `https://raw.githubusercontent.com/${GH_OWNER}/${GH_REPO}/${GH_BRANCH}`;
  const GH_API_BASE = `https://api.github.com/repos/${GH_OWNER}/${GH_REPO}`;
  const GH_TOKEN_KEY = "maktab49_gh_token_v1";

  // ==================== 1. PURE-JS + WEBCRYPTO PBKDF2-HMAC-SHA256 ====================
  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  function getRandomBytes(len) {
    const out = new Uint8Array(len);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(out);
    } else {
      for (let i = 0; i < len; i++) out[i] = Math.floor(Math.random() * 256);
    }
    return out;
  }

  // Pure-JS SHA-256 (har qanday eski telefon yoki Telegram WebView uchun 100% ishlaydi)
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256Bytes(msg) {
    const len = msg.length;
    const bitLen = len * 8;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false); odv.setUint32(4, h1, false); odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false); odv.setUint32(20, h5, false); odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
    return out;
  }

  function hmacSha256(keyBytes, dataBytes) {
    let key = keyBytes.length > 64 ? sha256Bytes(keyBytes) : keyBytes;
    const ipad = new Uint8Array(64 + dataBytes.length);
    const opad = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      const kb = i < key.length ? key[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    ipad.set(dataBytes, 64);
    opad.set(sha256Bytes(ipad), 64);
    return sha256Bytes(opad);
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(str);
    const encoded = unescape(encodeURIComponent(str));
    const arr = new Uint8Array(encoded.length);
    for (let i = 0; i < encoded.length; i++) arr[i] = encoded.charCodeAt(i);
    return arr;
  }

  async function pbkdf2Sha256Bytes(password, saltBytes, iterations) {
    // 1) Avval tezkor WebCrypto API (HTTPS / zamonaviy brauzerlar)
    if (window.crypto && window.crypto.subtle) {
      try {
        const key = await window.crypto.subtle.importKey("raw", utf8Bytes(password), "PBKDF2", false, ["deriveBits"]);
        const bits = await window.crypto.subtle.deriveBits(
          { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
          key,
          256
        );
        return new Uint8Array(bits);
      } catch {
        // Fallback pastda
      }
    }
    // 2) Pure-JS fallback (HTTP, eski telefonlar, Telegram/Instagram WebView)
    const pwBytes = utf8Bytes(password);
    const saltBlock = new Uint8Array(saltBytes.length + 4);
    saltBlock.set(saltBytes);
    saltBlock[saltBytes.length + 3] = 1;
    let u = hmacSha256(pwBytes, saltBlock);
    const out = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(pwBytes, u);
      for (let j = 0; j < 32; j++) out[j] ^= u[j];
    }
    return out;
  }

  async function hashPasswordWeb(password) {
    const salt = getRandomBytes(32);
    const derived = await pbkdf2Sha256Bytes(password, salt, 260000);
    return `pbkdf2_sha256$260000$${bytesToHex(salt)}$${bytesToHex(derived)}`;
  }

  async function verifyPasswordWeb(password, storedHash) {
    try {
      const [algo, iterStr, saltHex, hashHex] = String(storedHash || "").split("$");
      if (algo !== "pbkdf2_sha256") return false;
      const iterations = parseInt(iterStr, 10);
      const salt = hexToBytes(saltHex);
      const derived = await pbkdf2Sha256Bytes(password, salt, iterations);
      return constantTimeEqual(bytesToHex(derived), hashHex);
    } catch {
      return false;
    }
  }

  function validatePasswordStrength(pw) {
    if (!pw || pw.length < 8) return "Parol kamida 8 ta belgidan iborat bo'lishi kerak.";
    if (!/[A-Z]/.test(pw)) return "Parolda kamida bitta katta harf (A-Z) bo'lishi kerak.";
    if (!/[a-z]/.test(pw)) return "Parolda kamida bitta kichik harf (a-z) bo'lishi kerak.";
    if (!/[0-9]/.test(pw)) return "Parolda kamida bitta raqam (0-9) bo'lishi kerak.";
    return null;
  }

  // ==================== 2. INDEXEDDB + GITHUB CLOUD SYNC ====================
  const IDB_NAME = "maktab49_media_db";
  const IDB_STORE = "media_blobs";
  const blobUrlCache = new Map();

  function openMediaDB() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveBlobToIDB(key, blob) {
    const db = await openMediaDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(blob, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function getRawBlobFromIDB(key) {
    const db = await openMediaDB();
    return new Promise((resolve) => {
      const tx = db.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result instanceof Blob ? req.result : null);
      req.onerror = () => resolve(null);
    });
  }

  async function getBlobUrlFromIDB(key) {
    if (blobUrlCache.has(key)) return blobUrlCache.get(key);
    const blob = await getRawBlobFromIDB(key);
    if (!blob) return "";
    const u = URL.createObjectURL(blob);
    blobUrlCache.set(key, u);
    return u;
  }

  async function deleteBlobFromIDB(key) {
    try {
      const db = await openMediaDB();
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).delete(key);
      if (blobUrlCache.has(key)) {
        URL.revokeObjectURL(blobUrlCache.get(key));
        blobUrlCache.delete(key);
      }
    } catch { /* ignore */ }
  }

  const GH_CDN_BASE = `https://cdn.jsdelivr.net/gh/${GH_OWNER}/${GH_REPO}@${GH_BRANCH}`;

  async function resolveMediaPath(path, mediaType = "photo") {
    if (!path || typeof path !== "string") return "";
    if (path.startsWith("idb://")) return await getBlobUrlFromIDB(path.slice(6));
    if (path.startsWith("uploads/") && useStaticMode) {
      // Videolar uchun raw.githubusercontent.com ISHLAMAYDI (application/octet-stream + nosniff)!
      // GitHub Pages nisbiy manzili (uploads/...) haqiqiy video/mp4 + Range streaming beradi!
      if (mediaType === "video") {
        // Agar lokalda shu qurilmada keshlangan blob bo'lsa (GitHub Pages 30s build kutmasdan darhol o'ynaydi)
        const baseKey = path.split("/").pop().replace(/\.[^.]+$/, "");
        const localUrl = await getBlobUrlFromIDB(baseKey);
        if (localUrl) return localUrl;
        return path;
      }
      // Rasmlar uchun jsDelivr CDN yoki nisbiy GitHub Pages manzili (darhol yangilanadi!)
      return `${GH_CDN_BASE}/${path}`;
    }
    return path;
  }

  async function resolveVideoSources(path) {
    if (!path || typeof path !== "string") return [];
    if (path.startsWith("idb://")) {
      const u = await getBlobUrlFromIDB(path.slice(6));
      return u ? [u] : [];
    }
    if (path.startsWith("uploads/") && useStaticMode) {
      const sources = [];
      // 1) GitHub Pages (haqiqiy video/mp4 + Accept-Ranges: bytes, 50 MB gacha!)
      sources.push(path);
      // 2) jsDelivr CDN (GitHub Pages build tugashini kutmasdan 20 MB gacha darhol video/mp4!)
      sources.push(`${GH_CDN_BASE}/${path}`);
      // 3) Admin qurilmasida zaxira lokal blob (darhol ko'rish uchun)
      const baseKey = path.split("/").pop().replace(/\.[^.]+$/, "");
      const localUrl = await getBlobUrlFromIDB(baseKey);
      if (localUrl) sources.push(localUrl);
      return sources;
    }
    return [path];
  }

  function fileToDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(new Error("Faylni o'qib bo'lmadi."));
      reader.readAsDataURL(file);
    });
  }

  function fileToBase64Content(file) {
    return fileToDataUrl(file).then((du) => String(du).split(",")[1] || "");
  }

  function utf8ToBase64(str) {
    const bytes = utf8Bytes(str);
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function getGitHubToken() {
    return (localStorage.getItem(GH_TOKEN_KEY) || "").trim();
  }

  function formatGhError(status, apiMsg) {
    if (status === 401) return "GitHub token noto'g'ri yoki muddati tugagan. Yangi token yarating.";
    if (status === 403 || status === 404) {
      return "Tokenda maktab-49 ga yozish (repo) ruxsati yo'q! 'Tayyor GitHub Token yaratish' havolasini bosib, 'repo' katagi belgilangan yangi token yarating.";
    }
    if (status === 413 || status === 422) {
      return `Fayl juda katta yoki GitHub rad etdi (${apiMsg || status}). Video 50 MB dan kichik bo'lsin.`;
    }
    if (status === 409) return "Bir vaqtda ikkita o'zgarish to'qnashdi. Iltimos, 2 soniyadan keyin qayta bosing.";
    return `GitHub xatosi (${status}): ${apiMsg || "Internet ulanishini tekshiring."}`;
  }

  function base64ToUtf8(b64) {
    const clean = String(b64 || "").replace(/\s+/g, "");
    const bin = atob(clean);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (typeof TextDecoder !== "undefined") return new TextDecoder("utf-8").decode(bytes);
    return decodeURIComponent(escape(bin));
  }

  // Bir yoki bir nechta faylni (50 MB gacha video + data.json) BITTA atomar GitHub commit bilan yuklash!
  // "Update is not a fast forward" (422/409) bo'lsa avtomatik eng so'nggi HEAD bilan qayta urinadi!
  async function ghCommitFiles(filesMap, commitMsg) {
    const token = getGitHubToken();
    if (!token) return false;
    const headers = {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    };

    // 1. Har bir fayl uchun Git Blob yaratish (faqat 1 marta yuklanadi, 50 MB gacha!)
    const treeEntries = [];
    for (const [repoPath, base64Content] of Object.entries(filesMap)) {
      const blobRes = await fetch(`${GH_API_BASE}/git/blobs`, {
        method: "POST",
        headers,
        body: JSON.stringify({ content: base64Content, encoding: "base64" }),
      });
      if (!blobRes.ok) {
        const e = await blobRes.json().catch(() => ({}));
        throw new Error(formatGhError(blobRes.status, e.message));
      }
      const blobData = await blobRes.json();
      treeEntries.push({
        path: repoPath,
        mode: "100644",
        type: "blob",
        sha: blobData.sha,
      });
    }

    // 2. Eng so'nggi main HEAD ustiga atomar commit (3 martagacha auto-retry!)
    let lastErr = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const commitsRes = await fetch(`${GH_API_BASE}/commits?sha=${GH_BRANCH}&per_page=1&_t=${Date.now()}`, {
        headers,
        cache: "no-store",
      });
      if (!commitsRes.ok) {
        const e = await commitsRes.json().catch(() => ({}));
        throw new Error(formatGhError(commitsRes.status, e.message));
      }
      const commitsList = await commitsRes.json();
      if (!Array.isArray(commitsList) || !commitsList.length) {
        throw new Error("GitHub main branch commitlari topilmadi.");
      }
      const headCommitSha = commitsList[0].sha;
      const baseTreeSha = commitsList[0].commit.tree.sha;

      const treeRes = await fetch(`${GH_API_BASE}/git/trees`, {
        method: "POST",
        headers,
        body: JSON.stringify({ base_tree: baseTreeSha, tree: treeEntries }),
      });
      if (!treeRes.ok) {
        const e = await treeRes.json().catch(() => ({}));
        throw new Error(formatGhError(treeRes.status, e.message));
      }
      const newTreeSha = (await treeRes.json()).sha;

      const newCommitRes = await fetch(`${GH_API_BASE}/git/commits`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          message: commitMsg,
          tree: newTreeSha,
          parents: [headCommitSha],
        }),
      });
      if (!newCommitRes.ok) {
        const e = await newCommitRes.json().catch(() => ({}));
        throw new Error(formatGhError(newCommitRes.status, e.message));
      }
      const newCommitSha = (await newCommitRes.json()).sha;

      const patchRes = await fetch(`${GH_API_BASE}/git/refs/heads/${GH_BRANCH}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ sha: newCommitSha, force: false }),
      });
      if (patchRes.ok) return true;

      const patchErr = await patchRes.json().catch(() => ({}));
      if ((patchRes.status === 422 || patchRes.status === 409) && attempt < 2) {
        lastErr = new Error(formatGhError(patchRes.status, patchErr.message));
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
      throw new Error(formatGhError(patchRes.status, patchErr.message));
    }
    if (lastErr) throw lastErr;
    return true;
  }

  async function syncStoreToGitHub(store, commitMsg = "Update Maktab 49 site data", extraFiles = {}) {
    if (!useStaticMode) return false;
    const token = getGitHubToken();
    if (!token) {
      showToast("Faqat shu qurilmada saqlandi. Hamma ko'rishi uchun Boshqaruv → GitHub kalitini ulang!", "error");
      return false;
    }
    store.updated_at = Math.floor(Date.now() / 1000);
    saveLocalStore(store);
    const jsonStr = JSON.stringify(store, null, 2);
    const filesMap = Object.assign({}, extraFiles, { "data.json": utf8ToBase64(jsonStr) });
    await ghCommitFiles(filesMap, commitMsg);
    showToast("Barcha qurilmalarga saqlandi ✓", "success");
    return true;
  }

  async function fetchCloudDataOnLoad() {
    // 1) Avval 0-soniyali yangi GitHub API contents/data.json (admin o'zgarishi darhol hamma qurilmaga chiqadi!)
    try {
      const token = getGitHubToken();
      const headers = { Accept: "application/vnd.github+json" };
      if (token) headers.Authorization = `Bearer ${token}`;
      const apiRes = await fetch(`${GH_API_BASE}/contents/data.json?ref=${GH_BRANCH}&_t=${Date.now()}`, {
        headers,
        cache: "no-store",
      });
      if (apiRes.ok) {
        const meta = await apiRes.json();
        if (meta && meta.content) {
          const remote = JSON.parse(base64ToUtf8(meta.content));
          if (remote && remote.school && Array.isArray(remote.users)) {
            mergeRemoteStore(remote);
            return true;
          }
        }
      }
    } catch { /* fallback pastda */ }

    // 2) Zaxira: raw.githubusercontent.com, jsDelivr va lokal data.json
    const urls = [
      `${GH_RAW_BASE}/data.json?t=${Date.now()}`,
      `${GH_CDN_BASE}/data.json?t=${Date.now()}`,
      `data.json?t=${Date.now()}`,
    ];
    for (const u of urls) {
      try {
        const res = await fetch(u, { cache: "no-store" });
        if (!res.ok) continue;
        const remote = await res.json();
        if (remote && remote.school && Array.isArray(remote.users)) {
          mergeRemoteStore(remote);
          return true;
        }
      } catch { /* keyingi manzilga o'tish */ }
    }
    return false;
  }

  function mergeRemoteStore(remote) {
    const local = loadLocalStoreRaw();
    const seed = getSeedData();
    if (!Array.isArray(remote.announcements)) remote.announcements = seed.announcements;
    if (!Array.isArray(remote.achievements)) remote.achievements = seed.achievements;
    if (!Array.isArray(remote.instagram_posts)) remote.instagram_posts = seed.instagram_posts;
    if (!Array.isArray(remote.clubs)) remote.clubs = seed.clubs;

    if (!local || (remote.updated_at || 0) >= (local.updated_at || 0)) {
      saveLocalStore(remote);
    } else {
      local.users = remote.users;
      if (!Array.isArray(local.announcements)) local.announcements = remote.announcements;
      if (!Array.isArray(local.achievements)) local.achievements = remote.achievements;
      if (!Array.isArray(local.instagram_posts)) local.instagram_posts = remote.instagram_posts;
      if (!Array.isArray(local.clubs)) local.clubs = remote.clubs;
      saveLocalStore(local);
    }
  }

  // ==================== 3. STATIK STORE VA 4-URINISH / 120s BLOKLASH ====================
  const STORE_KEY = "maktab49_secure_store_v4";
  const SESSION_KEY = "maktab49_active_session_v4";
  const LOCKOUT_KEY = "maktab49_lockout_v4";
  const MAX_ATTEMPTS = 4;
  const LOCKOUT_SECONDS = 120;
  const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

  let toastTimer = null;
  function showToast(msg, type = "info") {
    const el = document.getElementById("global-toast");
    if (!el) return;
    el.textContent = msg;
    el.className = `global-toast ${type === "success" ? "toast-success" : type === "error" ? "toast-error" : ""}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
  }

  function getSeedData() {
    const now = Math.floor(Date.now() / 1000);
    return {
      version: 6,
      updated_at: 1796228000,
      users: [
        {
          id: 1,
          username: "admin49",
          password_hash: "pbkdf2_sha256$260000$a0db61dddd4078117d094889f529494c775b9fc8dd3f81c19f9bc7b0bac0c192$acbfca0048c8476a6c6542b2b3735e31c9ccdc5d1e053c4ae7f8eae467b6d497",
          full_name: "Matsapayev Bekzod Dilshod o'g'li",
          role: "admin",
          position: "Tizim administratori",
          is_active: 1,
          created_at: now,
        },
        {
          id: 2,
          username: "direktor49",
          password_hash: "pbkdf2_sha256$260000$ec227df2fc878c30c74fe418ffb4152cc8505bad16a6136915b6cb3d0140c3b3$55703d3178f9eabdb52378cbdd079e5cae9a59cbbdc7ad04c397a51d785999dc",
          full_name: "Alimov Elyor Kuriyaz o'g'li",
          role: "director",
          position: "Maktab direktori",
          is_active: 1,
          created_at: now,
        },
      ],
      school: {
        school_number: "49",
        school_name: "49-sonli umumiy o'rta ta'lim maktabi",
        platform_name: "Maktab 49 Ta'lim Platformasi",
        region: "Qoraqalpog'iston Respublikasi",
        district: "Ellikqal'a tumani",
        community: "Soribiy OFY",
        full_address: "Qoraqalpog'iston Respublikasi, Ellikqal'a tumani, Soribiy OFY",
        location_detail: "Qoraqalpog'iston Respublikasi, Ellikqal'a tumani, Soribiy OFY (Barhayot MFY, Xabarchi ko'chasi, 305-uy)",
        location_lat: "41.572770",
        location_lng: "60.890981",
        founded_date: "01/09/1988",
        total_teachers: "43",
        deputy_directors: "2",
        total_students: "473",
        phone_1: "+998 88 654 30 06",
        phone_2: "+998 77 312 84 85",
        instagram_url: "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw",
        instagram_handle: "@49_maktab_ellikqala",
        admin_name: "Matsapayev Bekzod Dilshod o'g'li",
      },
      leadership: [
        { id: 1, full_name: "Alimov Elyor Kuriyaz o'g'li", position: "Maktab direktori", category: "Direktor", phone: "+998 88 654 30 06", bio: "49-sonli umumiy o'rta ta'lim maktabining umumiy boshqaruvi, ta'lim sifati va rivojlanish strategiyasiga mas'ul." },
        { id: 2, full_name: "Matniyazov Muzaffar Ayitovich", position: "Direktor o'rinbosari", category: "Direktor o'rinbosari", phone: "+998 88 654 30 06", bio: "O'quv-tarbiya jarayonini tashkil etish, dars jadvali va pedagogik faoliyatni muvofiqlashtirish bo'yicha mas'ul." },
        { id: 3, full_name: "Abduraimov G'ayrat Tajiboy o'g'li", position: "Direktor o'rinbosari", category: "Direktor o'rinbosari", phone: "+998 77 312 84 85", bio: "Ma'naviy-ma'rifiy ishlar, o'quvchilar intizomi va maktab jamoasini qo'llab-quvvatlash bo'yicha mas'ul." },
        { id: 4, full_name: "Atadjanov Ikram Xakimovich", position: "Boshqaruv xodimi", category: "Boshqaruv xodimi", phone: "+998 77 312 84 85", bio: "Maktabning ma'muriy-xo'jalik va tashkiliy boshqaruv jarayonlariga mas'ul xodim." },
        { id: 5, full_name: "Matsapayev Bekzod Dilshod o'g'li", position: "Tizim administratori", category: "Axborot xavfsizligi va IT", phone: "+998 88 654 30 06 / +998 77 312 84 85", bio: "Maktab 49 ta'lim platformasining texnik barqarorligi, ma'lumotlar xavfsizligi va foydalanuvchi murojaatlariga mas'ul." },
      ],
      teachers: [
        { id: 1, full_name: "Abdraimov G'ayrat Tajiboy o'g'li", subject: "Direktor o'rinbosari, O'qituvchi", category: "Rahbariyat / Pedagog", phone: "", experience_years: 0 },
        { id: 2, full_name: "Alimov Elyor Kuriyaz o'g'li", subject: "Direktor", category: "Rahbariyat", phone: "", experience_years: 0 },
        { id: 3, full_name: "Allabergenova Nasiba Ismoilovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 4, full_name: "Amatov Jamoladdin Mirza o'g'li", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 5, full_name: "Amatova Gulobod Muxiddin qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 6, full_name: "Atadjanov Ikram Xakimovich", subject: "Boshqaruv xodimi, O'qituvchi", category: "Boshqaruv / Pedagog", phone: "", experience_years: 0 },
        { id: 7, full_name: "Ayitbayeva Fazilat Reyimbayevna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 8, full_name: "Ayitov Javlonbek Muzaffar o'g'li", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 9, full_name: "Bobadjanova Olmaxon Ruslanbek qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 10, full_name: "Doshanov Nurgali Muratovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 11, full_name: "Halillayeva Hosiyat Baxtiyorovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 12, full_name: "Ibragimov Muslimbek Mansurbek o'g'li", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 13, full_name: "Ibragimov Jurabek Bekmirzayevich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 14, full_name: "Iskandarov Mansurbek Ibragimovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 15, full_name: "Iskandarov Xasan Ismailovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 16, full_name: "Iskandarov Xusin Ismailovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 17, full_name: "Iskandarov Ravshanbek Ibragimovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 18, full_name: "Iskandarova Inabat Ibragimovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 19, full_name: "Iskandarova Nazakat Ismailovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 20, full_name: "Jumanazarova Dinara Ilxam qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 21, full_name: "Kamoladdinova Gulrux Kudrat qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 22, full_name: "Karimberdiyeva Maloxat Qutlumurot qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 23, full_name: "Kilichev Ilyas Shavkatovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 24, full_name: "Matniyazov Muzaffar Ayitovich", subject: "Direktor o'rinbosari, O'qituvchi", category: "Rahbariyat / Pedagog", phone: "", experience_years: 0 },
        { id: 25, full_name: "Nurimova Mubarak Urinbayevna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 26, full_name: "Ozodova Maxliyo Kurbanbay qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 27, full_name: "Qaribayev Azizbek Ababek o'g'li", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 28, full_name: "Reimov Rustam Azatovich", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 29, full_name: "Reimova Gulzira Ataxanovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 30, full_name: "Reyimbayeva Muyassar Ilxombek qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 31, full_name: "Reyimberdiyeva Intizor Maqsud qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 32, full_name: "Rsnazarova Gulbike Yedenbayevna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 33, full_name: "Ruzumbetova Dilbar Nizamovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 34, full_name: "Sadatdinova Guzal Saparbay qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 35, full_name: "Samandarova Dilrabo Ikrom qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 36, full_name: "To'raboyev Nodirbek Shavkat o'g'li", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 37, full_name: "Yerimbetova Nigora Allamovna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 38, full_name: "Yusupova Bibisara Alimbayevna", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 39, full_name: "Zaripova Mavluda Alimboy qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 40, full_name: "Sherniyazova Gulsara Abat qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 41, full_name: "Жалгасова Клара Рустамбековна", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 42, full_name: "Ибрагимова Мухлиса Мансурбек қизи", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
        { id: 43, full_name: "Zaripova Mavluda Alimboy qizi", subject: "O'qituvchi", category: "Pedagog xodim", phone: "", experience_years: 0 },
      ],
      gallery: [
        { id: 1, title: "Maktab old tomon ko'rinishi", category: "Old ko'rinish", description: "49-sonli umumiy o'rta ta'lim maktabining asosiy kirish qismi — o'zbek, qoraqalpoq va ingliz tillarida qutlov peshtaxtasi.", image_path: "entrance.jpg" },
        { id: 2, title: "Maktab binosi va hovlisi", category: "Old ko'rinish", description: "Soribiy OFY hududida joylashgan 49-maktabning old fasadi, ko'kalamzorlashtirilgan hovlisi va yorug' derazalari.", image_path: "yard.jpg" },
        { id: 3, title: "Zamonaviy o'quv sinf xonasi", category: "Sinf xonalari", description: "Yangi parta va stullar, o'quv ko'rgazmali qurollari hamda keng doska bilan jihozlangan yorug' sinf xonasi.", image_path: "classroom.jpg" },
        { id: 4, title: "Maktab axborot-kutubxona markazi", category: "Kutubxona", description: "\"Eng yaxshi kitobxon\" va \"Uchinchi Renessansga mening hissam\" burchaklariga ega boy kitob fondli o'quv zali.", image_path: "library.jpg" },
        { id: 5, title: "Maktab asosiy foyesi", category: "Ichki ko'rinish", description: "\"Yangi O'zbekiston — maktab ostonasidan boshlanadi\" shiori, dars jadvali va axborot ekraniga ega markaziy foye.", image_path: "hall_main.jpg" },
        { id: 6, title: "Davlat ramzlari va e'lonlar burchagi", category: "Ichki ko'rinish", description: "O'zbekiston va Qoraqalpog'iston davlat ramzlari, buyruqlar, e'lonlar va yurist maslahati stendlari.", image_path: "hall_board.jpg" },
        { id: 7, title: "O'quv binosi yo'lagi", category: "Ichki ko'rinish", description: "Milliy uyg'onish davri ma'rifatparvarlari portretlari bilan bezatilgan toza va keng maktab yo'lagi.", image_path: "corridor.jpg" },
      ],
      events: [
        {
          id: 1,
          title: "O'quvchilar tadbiri",
          media_type: "video",
          event_date: "2026-11-25",
          description: "49-sonli umumiy o'rta ta'lim maktabi o'quvchilari hayotidan videolavha.",
          media_path: "oquvchilar.mp4",
          poster_path: "entrance.jpg",
          created_at: now,
        },
      ],
      schedule: [
        { id: 1, class_name: "10-A", day_of_week: 1, lesson_number: 1, time_range: "08:30 - 09:15", subject: "Kelajak soati" },
        { id: 2, class_name: "10-A", day_of_week: 1, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Adabiyot" },
        { id: 3, class_name: "10-A", day_of_week: 1, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Rus tili" },
        { id: 4, class_name: "10-A", day_of_week: 1, lesson_number: 4, time_range: "11:00 - 11:45", subject: "Algebra" },
        { id: 5, class_name: "10-A", day_of_week: 1, lesson_number: 5, time_range: "11:50 - 12:35", subject: "Geografiya" },
        { id: 6, class_name: "10-A", day_of_week: 2, lesson_number: 1, time_range: "08:30 - 09:15", subject: "O'zbekiston tarixi" },
        { id: 7, class_name: "10-A", day_of_week: 2, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Fizika" },
        { id: 8, class_name: "10-A", day_of_week: 2, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Huquq" },
        { id: 9, class_name: "10-A", day_of_week: 2, lesson_number: 4, time_range: "11:00 - 11:45", subject: "Biologiya" },
        { id: 10, class_name: "10-A", day_of_week: 2, lesson_number: 5, time_range: "11:50 - 12:35", subject: "Jismoniy tarbiya" },
        { id: 11, class_name: "10-A", day_of_week: 2, lesson_number: 6, time_range: "12:40 - 13:25", subject: "Algebra" },
        { id: 12, class_name: "10-A", day_of_week: 3, lesson_number: 1, time_range: "08:30 - 09:15", subject: "Ingliz tili" },
        { id: 13, class_name: "10-A", day_of_week: 3, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Tarbiya" },
        { id: 14, class_name: "10-A", day_of_week: 3, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Informatika" },
        { id: 15, class_name: "10-A", day_of_week: 3, lesson_number: 4, time_range: "11:00 - 11:45", subject: "Ona tili" },
        { id: 16, class_name: "10-A", day_of_week: 3, lesson_number: 5, time_range: "11:50 - 12:35", subject: "ChQBT" },
        { id: 17, class_name: "10-A", day_of_week: 4, lesson_number: 1, time_range: "08:30 - 09:15", subject: "Adabiyot" },
        { id: 18, class_name: "10-A", day_of_week: 4, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Geografiya" },
        { id: 19, class_name: "10-A", day_of_week: 4, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Qoraqalpoq tili" },
        { id: 20, class_name: "10-A", day_of_week: 4, lesson_number: 4, time_range: "11:00 - 11:45", subject: "ChQBT" },
        { id: 21, class_name: "10-A", day_of_week: 4, lesson_number: 5, time_range: "11:50 - 12:35", subject: "Kimyo" },
        { id: 22, class_name: "10-A", day_of_week: 4, lesson_number: 6, time_range: "12:40 - 13:25", subject: "Fizika" },
        { id: 23, class_name: "10-A", day_of_week: 5, lesson_number: 1, time_range: "08:30 - 09:15", subject: "Jismoniy tarbiya" },
        { id: 24, class_name: "10-A", day_of_week: 5, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Algebra" },
        { id: 25, class_name: "10-A", day_of_week: 5, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Informatika" },
        { id: 26, class_name: "10-A", day_of_week: 5, lesson_number: 4, time_range: "11:00 - 11:45", subject: "Kimyo" },
        { id: 27, class_name: "10-A", day_of_week: 5, lesson_number: 5, time_range: "11:50 - 12:35", subject: "Geometriya" },
        { id: 28, class_name: "10-A", day_of_week: 6, lesson_number: 1, time_range: "08:30 - 09:15", subject: "Qoraqalpoq tarixi" },
        { id: 29, class_name: "10-A", day_of_week: 6, lesson_number: 2, time_range: "09:20 - 10:05", subject: "Rus tili" },
        { id: 30, class_name: "10-A", day_of_week: 6, lesson_number: 3, time_range: "10:10 - 10:55", subject: "Geometriya" },
        { id: 31, class_name: "10-A", day_of_week: 6, lesson_number: 4, time_range: "11:00 - 11:45", subject: "Ingliz tili" },
        { id: 32, class_name: "10-A", day_of_week: 6, lesson_number: 5, time_range: "11:50 - 12:35", subject: "Biologiya" },
      ],
      announcements: [
        {
          id: 1,
          title: "Maktabimizda fan to'garaklari faoliyat yuritmoqda",
          category: "O'quv jarayoni",
          date: "2026-12-02",
          body: "7–11-sinf o'quvchilari uchun Algebra (Do'shanov Nurgali), Ingliz tili (Jumanazarova Dinara) va Fizika (Iskandarov Xusin) fanlaridan bepul to'garaklar tashkil etilgan. Batafsil jadvalni 'To'garaklar' bo'limidan ko'rishingiz mumkin.",
          is_pinned: true,
          created_at: now,
        },
        {
          id: 2,
          title: "49-maktabning rasmiy Instagram sahifasi ishga tushirildi",
          category: "E'lon",
          date: "2026-12-01",
          body: "Maktab hayotidagi barcha tadbirlar, bayramlar va o'quvchilarimiz ishtirokidagi videolarni @49_maktab_ellikqala rasmiy Instagram sahifasida hamda ushbu saytning Yangiliklar → Instagram bo'limida kuzatib boring.",
          is_pinned: false,
          created_at: now,
        },
      ],
      achievements: [
        {
          id: 1,
          title: "Fan olimpiadalari va bilimlar bellashuvi",
          recipient: "49-maktab iqtidorli o'quvchilari",
          level: "Tuman bosqichi",
          date: "2026-11-20",
          description: "Aniq va tabiiy fanlar hamda xorijiy tillar yo'nalishida maktabimiz o'quvchilari yuqori natijalarni qayd etib, tuman miqyosida faxrli o'rinlarni qo'lga kiritishdi.",
          image_path: "classroom.jpg",
          created_at: now,
        },
        {
          id: 2,
          title: "\"Eng yaxshi kitobxon\" va ma'naviy-ma'rifiy tanlovlar",
          recipient: "Maktab axborot-kutubxona faollari",
          level: "Maktab va tuman",
          date: "2026-11-12",
          description: "O'quvchilar o'rtasida kitobxonlik madaniyatini rivojlantirish maqsadida o'tkazilgan tanlovlarda faol ishtirok etgan o'quvchilar faxriy yorliqlar bilan taqdirlandi.",
          image_path: "library.jpg",
          created_at: now,
        },
      ],
      instagram_posts: [
        {
          id: 1,
          title: "Ustozlar bayramiga bag'ishlangan video lavha",
          post_url: "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw",
          shortcode: "",
          media_type: "video",
          media_path: "uploads/ev_1795759291139.mp4",
          poster_path: "entrance.jpg",
          event_date: "2026-10-01",
          caption: "49-sonli maktab ustozlari bayramiga bag'ishlangan maxsus video lavha • @49_maktab_ellikqala",
          created_at: now,
        },
        {
          id: 2,
          title: "49-maktab o'quvchilari tadbiri",
          post_url: "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw",
          shortcode: "",
          media_type: "video",
          media_path: "oquvchilar.mp4",
          poster_path: "yard.jpg",
          event_date: "2026-11-25",
          caption: "Maktabimiz o'quvchilari hayotidan qiziqarli videolavha • @49_maktab_ellikqala",
          created_at: now,
        },
      ],
      clubs: [
        {
          id: 1,
          subject: "Algebra",
          teacher_name: "Do'shanov Nurgali",
          days: "Dushanba, Juma",
          time_range: "14:30 – 16:30",
          grades: "7–11-sinflar",
          description: "Matematika va algebra fanidan chuqurlashtirilgan mashg'ulotlar, masala yechish va olimpiadaga tayyorgarlik.",
          accent_color: "blue",
        },
        {
          id: 2,
          subject: "Ingliz tili",
          teacher_name: "Jumanazarova Dinara",
          days: "Seshanba, Payshanba",
          time_range: "15:00 – 17:00",
          grades: "9–11-sinflar",
          description: "Ingliz tili grammatikasi, erkin so'zlashuv va milliy sertifikat hamda IELTSga tayyorgarlik darslari.",
          accent_color: "emerald",
        },
        {
          id: 3,
          subject: "Fizika",
          teacher_name: "Iskandarov Xusin",
          days: "Chorshanba, Shanba",
          time_range: "14:00 – 15:30",
          grades: "10–11-sinflar",
          description: "Fizika qonuniyatlari, amaliy masalalar va oliy ta'lim muassasalariga kirish imtihonlariga tayyorgarlik.",
          accent_color: "indigo",
        },
      ],
      appeals: [],
      audit_logs: [
        {
          id: 1,
          event_type: "SYSTEM_INIT",
          username: "system",
          ip_address: "github-cloud",
          details: "Maktab 49 himoyalangan ta'lim platformasi ishga tushirildi.",
          severity: "info",
          created_at: now,
        },
      ],
    };
  }

  function loadLocalStoreRaw() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) return JSON.parse(raw);
      // Oldingi v2 xotirasidan video/tadbirlarni ko'chirib olish
      const oldRaw = localStorage.getItem("maktab49_secure_store_v2");
      if (oldRaw) {
        const old = JSON.parse(oldRaw);
        localStorage.setItem(STORE_KEY, JSON.stringify(old));
        return old;
      }
    } catch { /* ignore */ }
    return null;
  }

  function loadLocalStore() {
    const existing = loadLocalStoreRaw();
    if (existing) {
      const seed = getSeedData();
      if (!Array.isArray(existing.events)) existing.events = seed.events;
      if (!Array.isArray(existing.announcements)) existing.announcements = seed.announcements;
      if (!Array.isArray(existing.achievements)) existing.achievements = seed.achievements;
      if (!Array.isArray(existing.instagram_posts)) existing.instagram_posts = seed.instagram_posts;
      if (!Array.isArray(existing.clubs)) existing.clubs = seed.clubs;
      return existing;
    }
    const seed = getSeedData();
    localStorage.setItem(STORE_KEY, JSON.stringify(seed));
    return seed;
  }

  function saveLocalStore(store) {
    localStorage.setItem(STORE_KEY, JSON.stringify(store));
  }

  function addAudit(store, event_type, username, details, severity = "info") {
    store.audit_logs.unshift({
      id: Date.now(),
      event_type,
      username,
      ip_address: "https-client",
      details,
      severity,
      created_at: Math.floor(Date.now() / 1000),
    });
    store.audit_logs = store.audit_logs.slice(0, 80);
  }

  function getStaticSession() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const sess = JSON.parse(raw);
      if (!sess || Date.now() > sess.expires_at) {
        sessionStorage.removeItem(SESSION_KEY);
        return null;
      }
      return sess;
    } catch {
      return null;
    }
  }

  // ---- 4 urinish / 120 soniyalik jonli taymer boshqaruvi ----
  function getLockoutState() {
    try {
      const raw = localStorage.getItem(LOCKOUT_KEY);
      if (!raw) return { count: 0, lockUntil: 0 };
      const st = JSON.parse(raw);
      if (st.lockUntil && Date.now() >= st.lockUntil) {
        localStorage.removeItem(LOCKOUT_KEY);
        return { count: 0, lockUntil: 0 };
      }
      return { count: Number(st.count || 0), lockUntil: Number(st.lockUntil || 0) };
    } catch {
      return { count: 0, lockUntil: 0 };
    }
  }

  function setLockoutState(st) {
    localStorage.setItem(LOCKOUT_KEY, JSON.stringify(st));
  }

  function clearLockoutState() {
    localStorage.removeItem(LOCKOUT_KEY);
  }

  let lockoutInterval = null;

  function formatCountdown(sec) {
    const s = Math.max(0, Math.ceil(sec));
    const mm = String(Math.floor(s / 60)).padStart(2, "0");
    const ss = String(s % 60).padStart(2, "0");
    return `${mm}:${ss} (${s} soniya)`;
  }

  function startLockoutCountdown(secondsOrUntilMs, isTimestamp = false) {
    const until = isTimestamp ? secondsOrUntilMs : Date.now() + secondsOrUntilMs * 1000;
    setLockoutState({ count: MAX_ATTEMPTS, lockUntil: until });

    const box = document.getElementById("login-lockout-box");
    const cd = document.getElementById("lockout-countdown");
    const errEl = document.getElementById("login-error");
    const uIn = document.getElementById("login-username");
    const pIn = document.getElementById("login-password");
    const btn = document.getElementById("login-submit-btn");

    if (lockoutInterval) clearInterval(lockoutInterval);

    function tick() {
      const remSec = Math.ceil((until - Date.now()) / 1000);
      if (remSec <= 0) {
        clearInterval(lockoutInterval);
        lockoutInterval = null;
        clearLockoutState();
        box?.classList.add("hidden");
        if (uIn) uIn.disabled = false;
        if (pIn) pIn.disabled = false;
        if (btn) btn.disabled = false;
        if (errEl) {
          errEl.textContent = "Bloklash vaqti tugadi. Endi qayta urinib ko'rishingiz mumkin.";
          errEl.className = "alert-box alert-success";
        }
        return;
      }
      errEl?.classList.add("hidden");
      box?.classList.remove("hidden");
      if (cd) cd.textContent = formatCountdown(remSec);
      if (uIn) uIn.disabled = true;
      if (pIn) pIn.disabled = true;
      if (btn) btn.disabled = true;
    }

    tick();
    lockoutInterval = setInterval(tick, 1000);
  }

  function restoreLockoutIfActive() {
    const st = getLockoutState();
    if (st.lockUntil && st.lockUntil > Date.now()) {
      startLockoutCountdown(st.lockUntil, true);
      return true;
    }
    return false;
  }

  async function staticApiDispatch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const body = options.body ? JSON.parse(options.body) : {};
    const store = loadLocalStore();

    if (url === "/api/auth/me" && method === "GET") {
      const sess = getStaticSession();
      if (!sess) return { authenticated: false };
      return { authenticated: true, csrf_token: sess.csrf_token, user: sess.user };
    }

    if (url === "/api/auth/login" && method === "POST") {
      // Kirishdan oldin eng so'nggi login/parolni bulutdan (GitHub) darhol tortib olish!
      await fetchCloudDataOnLoad();
      const freshStore = loadLocalStore();

      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      const lockSt = getLockoutState();
      if (lockSt.lockUntil && lockSt.lockUntil > Date.now()) {
        const rem = Math.ceil((lockSt.lockUntil - Date.now()) / 1000);
        const err = new Error(`4 marta noto'g'ri kiritildi. ${rem} soniya kuting.`);
        err.retryAfter = rem;
        throw err;
      }

      const user = freshStore.users.find((u) => u.username.toLowerCase() === username.toLowerCase() && u.is_active);
      const valid = user ? await verifyPasswordWeb(password, user.password_hash) : false;

      if (!user || !valid) {
        const nextCount = lockSt.count + 1;
        const remaining = Math.max(MAX_ATTEMPTS - nextCount, 0);
        if (remaining === 0) {
          setLockoutState({ count: MAX_ATTEMPTS, lockUntil: Date.now() + LOCKOUT_SECONDS * 1000 });
          addAudit(freshStore, "LOGIN_LOCKED", username || "noma'lum", `4 ta xato urinish tufayli ${LOCKOUT_SECONDS} soniyaga bloklandi.`, "danger");
          saveLocalStore(freshStore);
          const err = new Error(`4 marta noto'g'ri kiritildi. ${LOCKOUT_SECONDS} soniya kuting.`);
          err.retryAfter = LOCKOUT_SECONDS;
          throw err;
        }
        setLockoutState({ count: nextCount, lockUntil: 0 });
        addAudit(freshStore, "LOGIN_FAILED", username || "noma'lum", `Noto'g'ri login yoki parol (qolgan: ${remaining}).`, "warning");
        saveLocalStore(freshStore);
        throw new Error(`Login yoki parol noto'g'ri. Qolgan urinishlar soni: ${remaining}.`);
      }

      if (user.role !== "admin" && user.role !== "director") {
        addAudit(freshStore, "LOGIN_DENIED", user.username, "Faqat admin va direktor kirishi mumkin.", "warning");
        saveLocalStore(freshStore);
        throw new Error("Tizimga kirish faqat Tizim administratori va Maktab direktori uchun!");
      }

      clearLockoutState();
      const pubUser = { id: user.id, username: user.username, full_name: user.full_name, role: user.role, position: user.position };
      const csrf = bytesToHex(getRandomBytes(16));
      sessionStorage.setItem(SESSION_KEY, JSON.stringify({ user: pubUser, csrf_token: csrf, expires_at: Date.now() + SESSION_TTL_MS }));
      addAudit(freshStore, "LOGIN_SUCCESS", user.username, `Muvaffaqiyatli kirish (${user.role}).`, "info");
      saveLocalStore(freshStore);
      return { ok: true, csrf_token: csrf, user: pubUser };
    }

    const sess = getStaticSession();
    const isManager = Boolean(sess && (sess.user.role === "admin" || sess.user.role === "director"));
    const isAdmin = Boolean(sess && sess.user.role === "admin");

    if (url === "/api/dashboard" && method === "GET") {
      return {
        school: store.school,
        leadership: store.leadership,
        teachers: store.teachers,
        gallery: store.gallery,
        events: store.events,
        announcements: store.announcements || [],
        achievements: store.achievements || [],
        instagram_posts: store.instagram_posts || [],
        clubs: store.clubs || [],
        appeals: isManager ? store.appeals : [],
      };
    }

    if (url === "/api/appeals" && method === "POST") {
      if (!body.sender_name || !body.phone || !body.message) throw new Error("Barcha majburiy maydonlarni to'ldiring.");
      const actor = sess ? sess.user.username : "mehmon";
      store.appeals.unshift({
        id: Date.now(),
        sender_name: body.sender_name,
        phone: body.phone,
        topic: body.topic || "Umumiy murojaat",
        message: body.message,
        status: "Yangi",
        created_by: actor,
        created_at: Math.floor(Date.now() / 1000),
      });
      addAudit(store, "APPEAL_SUBMIT", actor, `Yangi murojaat: ${body.topic || "Umumiy"}`, "info");
      saveLocalStore(store);
      if (getGitHubToken()) { try { await syncStoreToGitHub(store, "New appeal submitted"); } catch { /* ignore */ } }
      return { ok: true, message: "Murojaatingiz xavfsiz qabul qilindi!" };
    }

    if (!sess || !isManager) throw new Error("Bu amal faqat Tizim administratori va Maktab direktori uchun.");

    if (url === "/api/auth/logout" && method === "POST") {
      addAudit(store, "LOGOUT", sess.user.username, "Foydalanuvchi tizimdan chiqdi.", "info");
      saveLocalStore(store);
      sessionStorage.removeItem(SESSION_KEY);
      return { ok: true };
    }

    if (url === "/api/auth/change-password" && method === "POST") {
      if (!isAdmin) throw new Error("Login va parol o'zgartirish bo'limi faqat Tizim administratori uchun!");
      const u = store.users.find((x) => x.id === sess.user.id);
      if (!u || !(await verifyPasswordWeb(body.current_password || "", u.password_hash))) {
        throw new Error("Joriy admin paroli noto'g'ri kiritildi.");
      }

      const newUsername = String(body.new_username || "").trim();
      const newPw = String(body.new_password || "");
      let finalUsername = u.username;

      if (newUsername && newUsername.toLowerCase() !== u.username.toLowerCase()) {
        if (!/^[a-zA-Z0-9._-]{3,40}$/.test(newUsername)) {
          throw new Error("Yangi login 3-40 ta belgi (harf, raqam, ., _, -) bo'lishi kerak.");
        }
        const clash = store.users.find((x) => x.id !== u.id && x.username.toLowerCase() === newUsername.toLowerCase());
        if (clash) throw new Error("Bunday login allaqachon mavjud.");
        finalUsername = newUsername;
      }

      if (!newPw && finalUsername === u.username) {
        throw new Error("O'zgartirish uchun yangi login yoki yangi parolni kiriting.");
      }

      if (newPw) {
        const pwErr = validatePasswordStrength(newPw);
        if (pwErr) throw new Error(pwErr);
        u.password_hash = await hashPasswordWeb(newPw);
      }

      u.username = finalUsername;
      // Joriy sessiyadagi loginni ham darhol yangilash
      sess.user.username = finalUsername;
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(sess));

      addAudit(store, "PASSWORD_CHANGE", finalUsername, `Admin login/parol yangilandi (${finalUsername}).`, "info");
      saveLocalStore(store);
      const synced = await syncStoreToGitHub(store, `Update admin credentials (${finalUsername})`);
      const syncMsg = synced
        ? " Barcha boshqa qurilmalarda ham darhol ishlaydi!"
        : " (Boshqa qurilmalarda ham ishlashi uchun yuqorida GitHub Tokenni ulang.)";
      return {
        ok: true,
        username: finalUsername,
        message: `Admin logini (${finalUsername}) va paroli muvaffaqiyatli yangilandi!${syncMsg}`,
      };
    }

    if (url === "/api/admin/reset-password" && method === "POST") {
      if (!isAdmin) throw new Error("Faqat Tizim administratori parollarni o'zgartira oladi!");
      const target = store.users.find((x) => x.username.toLowerCase() === String(body.username || "").trim().toLowerCase());
      if (!target) throw new Error("Bunday loginli hisob topilmadi.");
      const pwErr = validatePasswordStrength(body.new_password);
      if (pwErr) throw new Error(pwErr);
      target.password_hash = await hashPasswordWeb(body.new_password);
      addAudit(store, "ADMIN_PASSWORD_RESET", sess.user.username, `${target.username} paroli yangilandi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Password reset for ${target.username}`);
      return { ok: true, message: `"${target.username}" hisobining paroli yangilandi!` };
    }

    if (url === "/api/admin/users" && method === "POST") {
      if (!isAdmin) throw new Error("Faqat Tizim administratori yangi hisob yarata oladi.");
      if (store.users.some((u) => u.username.toLowerCase() === String(body.username || "").toLowerCase())) {
        throw new Error("Bunday login allaqachon mavjud.");
      }
      const pwErr = validatePasswordStrength(body.password);
      if (pwErr) throw new Error(pwErr);
      store.users.push({
        id: Date.now(),
        username: body.username,
        password_hash: await hashPasswordWeb(body.password),
        full_name: body.full_name,
        role: body.role === "admin" ? "admin" : "director",
        position: body.position || "Rahbariyat",
        is_active: 1,
        created_at: Math.floor(Date.now() / 1000),
      });
      addAudit(store, "USER_CREATE", sess.user.username, `Yangi hisob yaratildi: ${body.username}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Create user ${body.username}`);
      return { ok: true };
    }

    if (url === "/api/school" && method === "PUT") {
      const allowed = ["total_students", "total_teachers", "deputy_directors", "founded_date", "phone_1", "phone_2"];
      for (const k of allowed) {
        if (body[k] !== undefined && String(body[k]).trim() !== "") store.school[k] = String(body[k]).trim();
      }
      addAudit(store, "SCHOOL_INFO_UPDATE", sess.user.username, "Maktab ko'rsatkichlari yangilandi.", "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Update school info");
      return { ok: true, school: store.school };
    }

    if (url === "/api/leadership" && method === "POST") {
      store.leadership.push({ id: Date.now(), full_name: body.full_name, position: body.position, category: body.position || "Rahbariyat", phone: body.phone || "", bio: body.bio || "" });
      addAudit(store, "LEADERSHIP_ADD", sess.user.username, `Rahbariyatga qo'shildi: ${body.full_name}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Add leadership member");
      return { ok: true, leadership: store.leadership };
    }

    if (url.startsWith("/api/leadership/") && method === "PUT") {
      const id = Number(url.split("/").pop());
      const item = store.leadership.find((x) => x.id === id);
      if (!item) throw new Error("Topilmadi.");
      item.full_name = body.full_name; item.position = body.position; item.phone = body.phone || ""; item.bio = body.bio || "";
      addAudit(store, "LEADERSHIP_UPDATE", sess.user.username, `Rahbariyat tahrirlandi: ${body.full_name}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Update leadership member");
      return { ok: true, leadership: store.leadership };
    }

    if (url.startsWith("/api/leadership/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      store.leadership = store.leadership.filter((x) => x.id !== id);
      addAudit(store, "LEADERSHIP_DELETE", sess.user.username, `Rahbariyat #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete leadership member");
      return { ok: true, leadership: store.leadership };
    }

    if (url === "/api/teachers" && method === "POST") {
      if (!body.full_name || body.full_name.length < 3) throw new Error("F.I.Sh. kamida 3 ta harf bo'lishi kerak.");
      store.teachers.push({ id: Date.now(), full_name: body.full_name, subject: body.subject || "O'qituvchi", category: body.category || "Pedagog xodim", phone: body.phone || "", experience_years: Number(body.experience_years || 0) });
      store.teachers.sort((a, b) => a.full_name.localeCompare(b.full_name));
      addAudit(store, "TEACHER_ADD", sess.user.username, `Yangi o'qituvchi qo'shildi: ${body.full_name}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Add teacher");
      return { ok: true, teachers: store.teachers };
    }

    if (url.startsWith("/api/teachers/") && method === "PUT") {
      const id = Number(url.split("/").pop());
      const t = store.teachers.find((x) => x.id === id);
      if (!t) throw new Error("O'qituvchi topilmadi.");
      t.full_name = body.full_name; t.subject = body.subject || "O'qituvchi"; t.category = body.category || "Pedagog xodim"; t.phone = body.phone || ""; t.experience_years = Number(body.experience_years || 0);
      addAudit(store, "TEACHER_UPDATE", sess.user.username, `Tahrirlandi: ${body.full_name}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Update teacher");
      return { ok: true, teachers: store.teachers };
    }

    if (url.startsWith("/api/teachers/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      store.teachers = store.teachers.filter((x) => x.id !== id);
      addAudit(store, "TEACHER_DELETE", sess.user.username, `O'qituvchi #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete teacher");
      return { ok: true, teachers: store.teachers };
    }

    if (url === "/api/schedule" && method === "PUT") {
      const cn = body.class_name || "10-A";
      const d = Number(body.day_of_week);
      const l = Number(body.lesson_number);
      const subj = String(body.subject || "").trim();
      const idx = store.schedule.findIndex((s) => s.class_name === cn && s.day_of_week === d && s.lesson_number === l);
      if (!subj) {
        if (idx >= 0) store.schedule.splice(idx, 1);
      } else if (idx >= 0) {
        store.schedule[idx].time_range = body.time_range;
        store.schedule[idx].subject = subj;
      } else {
        store.schedule.push({ id: Date.now(), class_name: cn, day_of_week: d, lesson_number: l, time_range: body.time_range, subject: subj });
      }
      addAudit(store, "SCHEDULE_UPDATE", sess.user.username, `Dars jadvali yangilandi: ${cn}, kun #${d}, ${l}-dars -> ${subj || "bo'sh"}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Update class schedule");
      return { ok: true, schedule: store.schedule };
    }

    if (url === "/api/announcements" && method === "POST") {
      if (!body.title || !body.body) throw new Error("Sarlavha va matnni to'ldiring.");
      if (!Array.isArray(store.announcements)) store.announcements = [];
      store.announcements.unshift({
        id: Date.now(),
        title: String(body.title).trim(),
        category: String(body.category || "E'lon").trim() || "E'lon",
        date: String(body.date || new Date().toISOString().slice(0, 10)).trim(),
        body: String(body.body).trim(),
        is_pinned: Boolean(body.is_pinned),
        created_at: Math.floor(Date.now() / 1000),
      });
      addAudit(store, "ANNOUNCEMENT_ADD", sess.user.username, `Yangi e'lon: ${body.title}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Add announcement: ${body.title}`);
      return { ok: true, announcements: store.announcements };
    }

    if (url.startsWith("/api/announcements/") && method === "PUT") {
      const id = Number(url.split("/").pop());
      const item = (store.announcements || []).find((x) => x.id === id);
      if (!item) throw new Error("E'lon topilmadi.");
      item.title = String(body.title || item.title).trim();
      item.category = String(body.category || "E'lon").trim() || "E'lon";
      item.date = String(body.date || item.date).trim();
      item.body = String(body.body || item.body).trim();
      item.is_pinned = Boolean(body.is_pinned);
      addAudit(store, "ANNOUNCEMENT_UPDATE", sess.user.username, `E'lon tahrirlandi: ${item.title}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Update announcement: ${item.title}`);
      return { ok: true, announcements: store.announcements };
    }

    if (url.startsWith("/api/announcements/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      store.announcements = (store.announcements || []).filter((x) => x.id !== id);
      addAudit(store, "ANNOUNCEMENT_DELETE", sess.user.username, `E'lon #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete announcement");
      return { ok: true, announcements: store.announcements };
    }

    if (url.startsWith("/api/achievements/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      const ach = (store.achievements || []).find((x) => x.id === id);
      if (ach && typeof ach.image_path === "string" && ach.image_path.startsWith("idb://")) {
        await deleteBlobFromIDB(ach.image_path.slice(6));
      }
      store.achievements = (store.achievements || []).filter((x) => x.id !== id);
      addAudit(store, "ACHIEVEMENT_DELETE", sess.user.username, `Yutuq #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete achievement");
      return { ok: true, achievements: store.achievements };
    }

    if (url.startsWith("/api/instagram/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      const ig = (store.instagram_posts || []).find((x) => x.id === id);
      if (ig && typeof ig.media_path === "string" && ig.media_path.startsWith("idb://")) {
        await deleteBlobFromIDB(ig.media_path.slice(6));
      }
      store.instagram_posts = (store.instagram_posts || []).filter((x) => x.id !== id);
      addAudit(store, "INSTAGRAM_DELETE", sess.user.username, `Instagram video #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete Instagram post");
      return { ok: true, instagram_posts: store.instagram_posts };
    }

    if (url === "/api/clubs" && method === "POST") {
      if (!body.subject || !body.teacher_name) throw new Error("Fan nomi va o'qituvchini kiriting.");
      if (!Array.isArray(store.clubs)) store.clubs = [];
      store.clubs.push({
        id: Date.now(),
        subject: String(body.subject).trim(),
        teacher_name: String(body.teacher_name).trim(),
        days: String(body.days || "").trim(),
        time_range: String(body.time_range || "").trim(),
        grades: String(body.grades || "").trim(),
        description: String(body.description || "").trim(),
        accent_color: String(body.accent_color || "blue").trim(),
      });
      addAudit(store, "CLUB_ADD", sess.user.username, `Yangi to'garak: ${body.subject}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Add club: ${body.subject}`);
      return { ok: true, clubs: store.clubs };
    }

    if (url.startsWith("/api/clubs/") && method === "PUT") {
      const id = Number(url.split("/").pop());
      const item = (store.clubs || []).find((x) => x.id === id);
      if (!item) throw new Error("To'garak topilmadi.");
      item.subject = String(body.subject || item.subject).trim();
      item.teacher_name = String(body.teacher_name || item.teacher_name).trim();
      item.days = String(body.days || "").trim();
      item.time_range = String(body.time_range || "").trim();
      item.grades = String(body.grades || "").trim();
      item.description = String(body.description || "").trim();
      item.accent_color = String(body.accent_color || "blue").trim();
      addAudit(store, "CLUB_UPDATE", sess.user.username, `To'garak tahrirlandi: ${item.subject}`, "info");
      saveLocalStore(store);
      await syncStoreToGitHub(store, `Update club: ${item.subject}`);
      return { ok: true, clubs: store.clubs };
    }

    if (url.startsWith("/api/clubs/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      store.clubs = (store.clubs || []).filter((x) => x.id !== id);
      addAudit(store, "CLUB_DELETE", sess.user.username, `To'garak #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete club");
      return { ok: true, clubs: store.clubs };
    }

    if (url.startsWith("/api/events/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      const ev = store.events.find((x) => x.id === id);
      if (ev && typeof ev.media_path === "string" && ev.media_path.startsWith("idb://")) {
        await deleteBlobFromIDB(ev.media_path.slice(6));
      }
      store.events = store.events.filter((x) => x.id !== id);
      addAudit(store, "EVENT_DELETE", sess.user.username, `Tadbir #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete event");
      return { ok: true, events: store.events };
    }

    if (url.startsWith("/api/gallery/") && method === "DELETE") {
      const id = Number(url.split("/").pop());
      const g = store.gallery.find((x) => x.id === id);
      if (g && typeof g.image_path === "string" && g.image_path.startsWith("idb://")) {
        await deleteBlobFromIDB(g.image_path.slice(6));
      }
      store.gallery = store.gallery.filter((x) => x.id !== id);
      addAudit(store, "GALLERY_DELETE", sess.user.username, `Sinf/maktab rasmi #${id} o'chirildi.`, "warning");
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Delete gallery photo");
      return { ok: true, gallery: store.gallery };
    }

    if (url === "/api/appeals" && method === "GET") return { appeals: store.appeals };

    if (url.startsWith("/api/appeals/") && method === "PUT") {
      const id = Number(url.split("/").pop());
      const item = store.appeals.find((a) => a.id === id);
      if (item) item.status = body.status;
      saveLocalStore(store);
      await syncStoreToGitHub(store, "Update appeal status");
      return { ok: true, appeals: store.appeals };
    }

    if (url === "/api/admin/security" && method === "GET") return { audit_logs: store.audit_logs };

    throw new Error("So'rov manzili topilmadi.");
  }

  // ==================== 4. ASOSIY ILOVA HOLATI VA UI ====================
  let useStaticMode = false;

  const state = {
    user: null,
    csrfToken: "",
    school: {},
    leadership: [],
    teachers: [],
    gallery: [],
    events: [],
    announcements: [],
    achievements: [],
    instagramPosts: [],
    clubs: [],
    appeals: [],
    auditLogs: [],
    currentPage: "home",
    newsTab: "announcements",
    galleryFilter: "all",
    eventsFilter: "all",
    lightboxItems: [],
    lightboxIndex: 0,
  };

  const PAGE_TITLES = {
    home: "Bosh sahifa",
    news: "Maktab yangiliklari",
    clubs: "Fan to'garaklari",
    leadership: "Maktab rahbariyati",
    teachers: "O'qituvchilar tarkibi",
    students: "O'quvchilar va ta'lim",
    gallery: "Sinf xonalari va galereya",
    location: "Maktab lokatsiyasi",
    contact: "Murojaatlar va aloqa",
    iq: "Interaktiv IQ Test",
    ai: "AI Yordamchi — Savol-javob",
    security: "Boshqaruv va xavfsizlik",
  };

  const ROLE_LABELS = { admin: "Tizim administratori", director: "Maktab direktori" };

  const DAYS_META = [
    { day: 1, short: "Dush", full: "Dushanba" },
    { day: 2, short: "Sesh", full: "Seshanba" },
    { day: 3, short: "Chor", full: "Chorshanba" },
    { day: 4, short: "Pay", full: "Payshanba" },
    { day: 5, short: "Jum", full: "Juma" },
    { day: 6, short: "Shan", full: "Shanba" },
    { day: 7, short: "Yak", full: "Yakshanba" },
  ];

  const DEFAULT_BELL_TIMES = {
    1: "08:30 - 09:15", 2: "09:20 - 10:05", 3: "10:10 - 10:55",
    4: "11:00 - 11:45", 5: "11:50 - 12:35", 6: "12:40 - 13:25",
  };

  const UZ_MONTHS = ["yanvar", "fevral", "mart", "aprel", "may", "iyun", "iyul", "avgust", "sentabr", "oktabr", "noyabr", "dekabr"];

  function getInitialSchoolDay() {
    const jsDay = new Date().getDay();
    return jsDay === 0 ? 1 : jsDay;
  }

  function getCurrentWeekDates() {
    const now = new Date();
    const jsDay = now.getDay();
    const diffToMon = jsDay === 0 ? -6 : 1 - jsDay;
    const monday = new Date(now.getFullYear(), now.getMonth(), now.getDate() + diffToMon);
    return DAYS_META.map((d, idx) => {
      const dt = new Date(monday.getFullYear(), monday.getMonth(), monday.getDate() + idx);
      return { ...d, dateNum: dt.getDate(), monthName: UZ_MONTHS[dt.getMonth()] };
    });
  }

  // Yagona zamonaviy Cosmic Aurora dizayn (oq/qora rejim almashtirgichi olib tashlangan)
  document.documentElement.removeAttribute("data-theme");

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function getInitials(name) {
    const parts = String(name || "M4").trim().split(/\s+/);
    return ((parts[0]?.[0] || "") + (parts[1]?.[0] || "")).toUpperCase() || "M4";
  }

  function formatTimestamp(ts) {
    if (!ts) return "—";
    return new Date(ts * 1000).toLocaleString("uz-UZ", {
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
    });
  }

  async function apiFetch(url, options = {}) {
    if (useStaticMode) return staticApiDispatch(url, options);
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (state.csrfToken && options.method && options.method !== "GET") headers["X-CSRF-Token"] = state.csrfToken;
    try {
      const res = await fetch(url, { credentials: "same-origin", ...options, headers });
      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        useStaticMode = true;
        return staticApiDispatch(url, options);
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error || "Server xatoligi yuz berdi.");
        err.status = res.status;
        if (data.retry_after) err.retryAfter = data.retry_after;
        throw err;
      }
      return data;
    } catch (err) {
      if (err && err.status) throw err;
      useStaticMode = true;
      return staticApiDispatch(url, options);
    }
  }

  const loginView = document.getElementById("login-view");
  const appView = document.getElementById("app-view");
  const loginForm = document.getElementById("login-form");
  const loginUsername = document.getElementById("login-username");
  const loginPassword = document.getElementById("login-password");
  const loginError = document.getElementById("login-error");
  const loginSubmitBtn = document.getElementById("login-submit-btn");
  const hintUsername = document.getElementById("hint-username");
  const hintPassword = document.getElementById("hint-password");
  const topNavMenu = document.getElementById("top-nav-menu");
  const mobileNavToggle = document.getElementById("mobile-nav-toggle");

  function syncHints() {
    hintUsername.classList.toggle("is-filled", loginUsername.value.trim().length > 0);
    hintPassword.classList.toggle("is-filled", loginPassword.value.length > 0);
  }
  loginUsername.addEventListener("input", syncHints);
  loginPassword.addEventListener("input", syncHints);

  document.getElementById("toggle-pw-btn").addEventListener("click", () => {
    const isPw = loginPassword.type === "password";
    loginPassword.type = isPw ? "text" : "password";
    document.getElementById("eye-icon-open").classList.toggle("hidden", isPw);
    document.getElementById("eye-icon-closed").classList.toggle("hidden", !isPw);
  });

  function openModal(id) { document.getElementById(id)?.classList.remove("hidden"); }
  function closeModal(id) { document.getElementById(id)?.classList.add("hidden"); }
  document.querySelectorAll("[data-close-modal]").forEach((el) => el.addEventListener("click", () => closeModal(el.dataset.closeModal)));
  document.getElementById("open-help-btn").addEventListener("click", () => openModal("help-modal"));
  document.getElementById("open-help-btn-2").addEventListener("click", () => openModal("help-modal"));

  function updateCloudStatusUI() {
    const badge = document.getElementById("gh-sync-status-badge");
    const banners = document.querySelectorAll("[data-cloud-banner]");
    const token = getGitHubToken();

    if (!useStaticMode) {
      if (badge) badge.textContent = "Lokal SQLite serveri faol ✓";
      banners.forEach((b) => b.classList.add("hidden"));
      return;
    }

    if (token) {
      if (badge) {
        badge.textContent = "GitHub Cloud ulangan ✓";
        badge.style.background = "rgba(22,163,74,0.14)";
        badge.style.color = "#15803d";
      }
      banners.forEach((b) => {
        b.classList.add("is-connected");
        const txt = b.querySelector("[data-cloud-status-text]");
        if (txt) txt.textContent = "GitHub Cloud ulangan ✓ — Saytdan kiritgan barcha o'zgarishlaringiz hamma qurilmalarda avtomatik ko'rinadi!";
      });
    } else {
      if (badge) {
        badge.textContent = "Ulanmagan (faqat shu qurilma)";
        badge.style.background = "";
        badge.style.color = "";
      }
      banners.forEach((b) => {
        b.classList.remove("is-connected");
        const txt = b.querySelector("[data-cloud-status-text]");
        if (txt) txt.textContent = "Admin qilgan o'zgarishlar hamma qurilmalarda ko'rinishi uchun Boshqaruv bo'limida GitHub kalitini bir marta ulang.";
      });
    }
  }

  // GitHub Cloud ulash / sinash / qo'lda yuklash
  document.getElementById("gh-token-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("gh-token-feedback");
    const btn = document.getElementById("gh-connect-btn");
    const token = document.getElementById("gh-token-input").value.trim();
    fb.className = "alert-box hidden";
    if (!token) {
      fb.textContent = "Iltimos, GitHub Tokenni kiriting.";
      fb.className = "alert-box alert-error";
      return;
    }
    btn.disabled = true;
    btn.textContent = "Tekshirilmoqda...";
    try {
      const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" };
      const uRes = await fetch("https://api.github.com/user", { headers, cache: "no-store" });
      if (!uRes.ok) {
        throw new Error("Token noto'g'ri yoki muddati o'tgan. Yangi token yaratib qayta urinib ko'ring.");
      }
      // Classic token (ghp_...) uchun 'repo' yozish ruxsati borligini aniq tekshirish!
      const scopes = (uRes.headers.get("x-oauth-scopes") || "").toLowerCase();
      if (token.startsWith("ghp_") && !scopes.includes("repo")) {
        throw new Error("Bu Classic tokenda 'repo' katagi belgilanmagan! Yuqoridagi 'Tayyor GitHub Token yaratish' havolasidan 'repo' belgilangan yangi token yarating.");
      }
      const rRes = await fetch(`${GH_API_BASE}/contents/data.json?ref=${GH_BRANCH}&_t=${Date.now()}`, { headers, cache: "no-store" });
      if (!rRes.ok) {
        throw new Error("Tokenda maktab-49 repozitoriysiga ruxsat yo'q. Classic token (repo belgilangan) yarating.");
      }
      localStorage.setItem(GH_TOKEN_KEY, token);
      document.getElementById("gh-token-input").value = "";
      updateCloudStatusUI();
      fb.textContent = "GitHub muvaffaqiyatli ulandi! Endi barcha o'zgarishlar va videolar hamma qurilmalarga avtomatik saqlanadi.";
      fb.className = "alert-box alert-success";
      showToast("GitHub Cloud ulandi ✓", "success");
    } catch (err) {
      fb.textContent = err.message;
      fb.className = "alert-box alert-error";
    } finally {
      btn.disabled = false;
      btn.textContent = "Sinash va Ulash";
    }
  });

  document.getElementById("gh-disconnect-btn")?.addEventListener("click", () => {
    localStorage.removeItem(GH_TOKEN_KEY);
    updateCloudStatusUI();
    showToast("GitHub ulanishi uzildi.", "info");
  });

  document.getElementById("gh-push-now-btn")?.addEventListener("click", async () => {
    const fb = document.getElementById("gh-token-feedback");
    fb.className = "alert-box hidden";
    if (!getGitHubToken()) {
      fb.textContent = "Avval yuqorida GitHub Tokenni kiriting va 'Sinash va Ulash' tugmasini bosing.";
      fb.className = "alert-box alert-error";
      return;
    }
    const btn = document.getElementById("gh-push-now-btn");
    btn.disabled = true;
    btn.textContent = "Yuklanmoqda...";
    try {
      const store = loadLocalStore();
      const extraFiles = {};
      for (const ev of store.events) {
        if (typeof ev.media_path === "string" && ev.media_path.startsWith("idb://")) {
          const blob = await getRawBlobFromIDB(ev.media_path.slice(6));
          if (blob) {
            if (blob.size > 50 * 1024 * 1024) {
              throw new Error(`"${ev.title}" videosi 50 MB dan katta (${(blob.size / 1048576).toFixed(1)} MB). Kichikroq video yuklang.`);
            }
            const ext = ev.media_type === "video" ? "mp4" : "jpg";
            const repoPath = `uploads/ev_${ev.id}.${ext}`;
            extraFiles[repoPath] = await fileToBase64Content(blob);
            ev.media_path = repoPath;
          }
        }
      }
      for (const g of store.gallery || []) {
        if (typeof g.image_path === "string" && g.image_path.startsWith("idb://")) {
          const blob = await getRawBlobFromIDB(g.image_path.slice(6));
          if (blob) {
            const repoPath = `uploads/gal_${g.id}.jpg`;
            extraFiles[repoPath] = await fileToBase64Content(blob);
            g.image_path = repoPath;
          }
        }
      }
      for (const a of store.achievements || []) {
        if (typeof a.image_path === "string" && a.image_path.startsWith("idb://")) {
          const blob = await getRawBlobFromIDB(a.image_path.slice(6));
          if (blob) {
            const repoPath = `uploads/ach_${a.id}.jpg`;
            extraFiles[repoPath] = await fileToBase64Content(blob);
            a.image_path = repoPath;
          }
        }
      }
      for (const ig of store.instagram_posts || []) {
        if (typeof ig.media_path === "string" && ig.media_path.startsWith("idb://")) {
          const blob = await getRawBlobFromIDB(ig.media_path.slice(6));
          if (blob) {
            if (blob.size > 50 * 1024 * 1024) {
              throw new Error(`"${ig.title}" videosi 50 MB dan katta.`);
            }
            const repoPath = `uploads/ig_${ig.id}.mp4`;
            extraFiles[repoPath] = await fileToBase64Content(blob);
            ig.media_path = repoPath;
          }
        }
      }
      await syncStoreToGitHub(store, "Sync all Maktab 49 changes and media to all devices", extraFiles);
      fb.textContent = "Barcha lokal o'zgarishlar, rasmlar va videolar GitHub'ga yuklandi! Endi hamma qurilmalarda ko'rinadi.";
      fb.className = "alert-box alert-success";
      await loadDashboardData();
    } catch (err) {
      fb.textContent = "Yuklashda xatolik: " + err.message;
      fb.className = "alert-box alert-error";
    } finally {
      btn.disabled = false;
      btn.textContent = "Hozir barcha o'zgarishlarni yuklash";
    }
  });

  // ---- Init / Session ----
  async function checkSession() {
    try {
      const res = await apiFetch("/api/auth/me");
      if (useStaticMode) {
        await fetchCloudDataOnLoad();
      }
      if (res.authenticated && (res.user.role === "admin" || res.user.role === "director")) {
        state.user = res.user;
        state.csrfToken = res.csrf_token;
      } else {
        state.user = null;
        state.csrfToken = "";
      }
    } catch {
      useStaticMode = true;
      await fetchCloudDataOnLoad();
      state.user = null;
      state.csrfToken = "";
    }
    await enterApp();
  }

  function openLoginScreen() {
    closeMobileSidebar();
    loginError.classList.add("hidden");
    loginError.className = "alert-box alert-error hidden";
    loginPassword.value = "";
    syncHints();
    appView.classList.add("hidden");
    loginView.classList.remove("hidden");
    if (!restoreLockoutIfActive()) {
      loginUsername.disabled = false;
      loginPassword.disabled = false;
      loginSubmitBtn.disabled = false;
      loginUsername.focus();
    }
  }

  function closeLoginScreen() {
    loginView.classList.add("hidden");
    appView.classList.remove("hidden");
  }

  document.querySelectorAll("[data-open-login]").forEach((btn) => btn.addEventListener("click", openLoginScreen));
  document.getElementById("back-to-site-btn")?.addEventListener("click", closeLoginScreen);

  function syncRoleVisibility() {
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const isSuperAdmin = Boolean(state.user && state.user.role === "admin");

    document.querySelectorAll(".admin-only").forEach((el) => el.classList.toggle("hidden", !isManager));
    document.querySelectorAll(".superadmin-only").forEach((el) => el.classList.toggle("hidden", !isSuperAdmin));
    document.querySelectorAll(".guest-only").forEach((el) => el.classList.toggle("hidden", isManager));

    if (isManager) {
      document.getElementById("user-avatar").textContent = getInitials(state.user.full_name);
      document.getElementById("user-fullname").textContent = state.user.full_name;
      document.getElementById("user-role-label").textContent = ROLE_LABELS[state.user.role] || state.user.role;
      const adminUserInput = document.getElementById("new-admin-username");
      if (adminUserInput && state.user.role === "admin") {
        adminUserInput.value = state.user.username || "admin49";
      }
      updateCloudStatusUI();
    }
  }

  async function enterApp() {
    loginView.classList.add("hidden");
    appView.classList.remove("hidden");
    document.querySelectorAll("img[data-auth-src]").forEach((img) => {
      img.src = img.dataset.authSrc;
    });

    syncRoleVisibility();
    await loadDashboardData();
    if (state.currentPage === "security" && !state.user) {
      switchPage("home");
    } else {
      switchPage(state.currentPage || "home");
    }
  }

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (restoreLockoutIfActive()) return;

    loginError.className = "alert-box alert-error hidden";
    const username = loginUsername.value.trim();
    const password = loginPassword.value;
    if (!username || !password) {
      loginError.textContent = "Iltimos, login va parolni kiriting.";
      loginError.classList.remove("hidden");
      return;
    }

    loginSubmitBtn.disabled = true;
    const origText = loginSubmitBtn.querySelector("span")?.textContent || "Tizimga kiring";
    if (loginSubmitBtn.querySelector("span")) loginSubmitBtn.querySelector("span").textContent = "Tekshirilmoqda...";

    try {
      const res = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      state.user = res.user;
      state.csrfToken = res.csrf_token;
      loginPassword.value = "";
      await enterApp();
    } catch (err) {
      if (err && err.retryAfter) {
        startLockoutCountdown(err.retryAfter, false);
      } else {
        loginError.textContent = err.message;
        loginError.className = "alert-box alert-error";
      }
    } finally {
      if (loginSubmitBtn.querySelector("span")) loginSubmitBtn.querySelector("span").textContent = origText;
      if (!getLockoutState().lockUntil) {
        loginSubmitBtn.disabled = false;
      }
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try { await apiFetch("/api/auth/logout", { method: "POST", body: JSON.stringify({}) }); } catch { /* ignore */ }
    state.user = null;
    state.csrfToken = "";
    state.appeals = [];
    state.auditLogs = [];
    closeMobileSidebar();
    syncRoleVisibility();
    await loadDashboardData();
    switchPage("home");
  });

  async function loadDashboardData() {
    const data = await apiFetch("/api/dashboard");
    state.school = data.school || {};
    state.leadership = (data.leadership || []).map(enrichLeader);
    state.teachers = (data.teachers || []).map(enrichTeacher);
    state.gallery = data.gallery || [];
    state.events = data.events || [];
    state.announcements = data.announcements || [];
    state.achievements = data.achievements || [];
    state.instagramPosts = data.instagram_posts || [];
    state.clubs = data.clubs || [];
    state.appeals = data.appeals || [];

    await renderHome();
    renderAnnouncements();
    await renderEvents();
    await renderAchievements();
    await renderInstagram();
    renderClubs();
    renderLeadership();
    renderTeachers();
    await renderGallery();
    renderLocation();
    renderAppeals();
    fillSchoolEditForm();

    if (state.user && (state.user.role === "admin" || state.user.role === "director")) {
      loadSecurityAudit();
      updateCloudStatusUI();
    }
  }

  async function loadSecurityAudit() {
    try {
      const data = await apiFetch("/api/admin/security");
      state.auditLogs = data.audit_logs || [];
      renderAuditLogs();
    } catch { /* ignore */ }
  }

  // ---- Yuqori menyu (Desktop + Mobil ochiluvchi menyu) ----
  function closeMobileSidebar() {
    topNavMenu?.classList.remove("mobile-open");
    mobileNavToggle?.setAttribute("aria-expanded", "false");
  }

  mobileNavToggle?.addEventListener("click", () => {
    const willOpen = !topNavMenu?.classList.contains("mobile-open");
    topNavMenu?.classList.toggle("mobile-open", willOpen);
    mobileNavToggle?.setAttribute("aria-expanded", String(willOpen));
  });

  window.addEventListener("resize", () => {
    if (window.innerWidth > 1024) closeMobileSidebar();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMobileSidebar();
  });

  function pauseAllNewsVideos() {
    document.querySelectorAll("#events-grid video, #instagram-grid video").forEach((v) => v.pause());
  }

  function switchPage(pageKey) {
    if (pageKey === "events") {
      pageKey = "news";
      switchNewsTab("events");
    }
    if (state.currentPage === "news" && pageKey !== "news") {
      pauseAllNewsVideos();
    }
    state.currentPage = pageKey;
    document.querySelectorAll(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.page === pageKey));
    document.querySelectorAll(".page-section").forEach((sec) => sec.classList.toggle("active", sec.id === `page-${pageKey}`));
    const titleEl = document.getElementById("current-page-title");
    if (titleEl) {
      titleEl.textContent = PAGE_TITLES[pageKey] || "Maktab 49";
      if (currentScript === "reformed") scheduleScriptRefresh();
    }
    document.getElementById("floating-ai-btn")?.classList.toggle("hidden", pageKey === "ai");
    closeMobileSidebar();
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (pageKey === "ai") {
      initAiWelcomeIfNeeded();
      setTimeout(() => document.getElementById("ai-chat-input")?.focus(), 120);
    }
    if (pageKey === "iq") {
      renderIqBestBanner();
    }
  }

  document.querySelectorAll(".nav-item").forEach((btn) => btn.addEventListener("click", () => switchPage(btn.dataset.page)));
  document.querySelectorAll("[data-goto]").forEach((btn) => btn.addEventListener("click", () => switchPage(btn.dataset.goto)));

  // ---- 1. Bosh sahifa ----
  async function renderHome() {
    animateStatCounter(document.getElementById("stat-students"), state.school.total_students || "473");
    document.getElementById("students-page-total").textContent = state.school.total_students || "473";
    animateStatCounter(document.getElementById("stat-teachers"), state.school.total_teachers || "43");
    animateStatCounter(document.getElementById("stat-deputies"), state.school.deputy_directors || "2");
    animateStatCounter(document.getElementById("stat-founded"), "1988");
    statsAnimatedOnce = true;
    const p1 = state.school.phone_1 || "+998 88 654 30 06";
    const p2 = state.school.phone_2 || "+998 77 312 84 85";
    const hp = document.getElementById("hero-phones");
    if (hp) {
      hp.innerHTML = `<a href="tel:${esc(p1.replace(/\s+/g, ""))}">${esc(p1.replace(/^\+998\s*/, ""))}</a> • <a href="tel:${esc(p2.replace(/\s+/g, ""))}">${esc(p2.replace(/^\+998\s*/, ""))}</a>`;
    }

    const mini = document.getElementById("home-mini-gallery");
    const previewItems = state.gallery.slice(1, 5);
    const resolved = await Promise.all(previewItems.map(async (item) => ({ ...item, _src: await resolveMediaPath(item.image_path) })));
    mini.innerHTML = resolved
      .map(
        (item, idx) => `
      <div class="mini-photo-card" data-preview-idx="${idx}">
        <img src="${esc(item._src)}" alt="${esc(item.title)}" loading="lazy" />
        <span>${esc(item.title)}</span>
      </div>`
      )
      .join("");
    mini.querySelectorAll(".mini-photo-card").forEach((el) => {
      el.addEventListener("click", () => openLightbox(resolved.map((x) => ({ image_path: x._src, title: x.title, description: x.description })), Number(el.dataset.previewIdx)));
    });

    // Bosh sahifadagi so'nggi yangiliklar ko'rinishi
    const newsPreview = document.getElementById("home-news-preview");
    if (newsPreview) {
      const topAnn = state.announcements.slice(0, 3);
      if (!topAnn.length) {
        newsPreview.innerHTML = `<div style="color:var(--text-soft);font-size:13.5px;">Hozircha e'lonlar yo'q.</div>`;
      } else {
        newsPreview.innerHTML = topAnn
          .map(
            (a) => `
          <div class="home-preview-item" data-home-goto="news">
            <div class="home-preview-top">
              <span class="ann-cat-pill">${esc(a.category || "E'lon")}</span>
              <span class="ann-date">${esc(a.date || "")}</span>
            </div>
            <strong>${esc(a.title)}</strong>
            <p>${esc(a.body)}</p>
          </div>`
          )
          .join("");
        newsPreview.querySelectorAll("[data-home-goto]").forEach((el) => el.addEventListener("click", () => switchPage("news")));
      }
    }

    // Bosh sahifadagi faol to'garaklar ko'rinishi
    const clubsPreview = document.getElementById("home-clubs-preview");
    if (clubsPreview) {
      const topClubs = state.clubs.slice(0, 4);
      if (!topClubs.length) {
        clubsPreview.innerHTML = `<div style="color:var(--text-soft);font-size:13.5px;">Hozircha to'garaklar kiritilmagan.</div>`;
      } else {
        clubsPreview.innerHTML = topClubs
          .map(
            (c) => `
          <div class="home-preview-item" data-home-club>
            <div class="home-preview-top">
              <strong>${esc(c.subject)} — ${esc(c.teacher_name)}</strong>
              <span class="ann-cat-pill">${esc(c.grades)}</span>
            </div>
            <div class="home-club-meta">
              <span>📅 ${esc(c.days)}</span>
              <span>🕒 ${esc(c.time_range)}</span>
            </div>
          </div>`
          )
          .join("");
        clubsPreview.querySelectorAll("[data-home-club]").forEach((el) => el.addEventListener("click", () => switchPage("clubs")));
      }
    }
  }

  // ---- 2. YANGILIKLAR (E'lonlar, Tadbirlar, Yutuqlar, Instagram) ----
  function switchNewsTab(tabKey) {
    if (state.newsTab !== tabKey) pauseAllNewsVideos();
    state.newsTab = tabKey;
    document.querySelectorAll("[data-news-tab]").forEach((btn) => {
      const active = btn.dataset.newsTab === tabKey;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    ["announcements", "events", "achievements", "instagram"].forEach((k) => {
      const panel = document.getElementById(`news-panel-${k}`);
      if (panel) {
        panel.classList.toggle("active", k === tabKey);
        panel.classList.toggle("hidden", k !== tabKey);
      }
    });
  }

  document.querySelectorAll("[data-news-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchNewsTab(btn.dataset.newsTab));
  });

  function updateNewsTabCounts() {
    const cAnn = document.getElementById("news-count-announcements");
    const cEv = document.getElementById("news-count-events");
    const cAch = document.getElementById("news-count-achievements");
    const cIg = document.getElementById("news-count-instagram");
    if (cAnn) cAnn.textContent = String(state.announcements.length);
    if (cEv) cEv.textContent = String(state.events.length);
    if (cAch) cAch.textContent = String(state.achievements.length);
    if (cIg) cIg.textContent = String(state.instagramPosts.length);
  }

  // -- 2A. E'LONLAR --
  function renderAnnouncements() {
    updateNewsTabCounts();
    const grid = document.getElementById("announcements-grid");
    if (!grid) return;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const sorted = [...state.announcements].sort((a, b) => Number(Boolean(b.is_pinned)) - Number(Boolean(a.is_pinned)) || (b.created_at || 0) - (a.created_at || 0));
    if (!sorted.length) {
      grid.innerHTML = `<div class="card" style="color:var(--text-soft);">Hozircha e'lonlar kiritilmagan.</div>`;
      return;
    }
    grid.innerHTML = sorted
      .map(
        (a) => `
      <article class="announcement-card ${a.is_pinned ? "is-pinned" : ""}">
        <div class="ann-top-row">
          <div class="ann-badges">
            ${a.is_pinned ? `<span class="ann-pin-badge">Muhim</span>` : ""}
            <span class="ann-cat-pill">${esc(a.category || "E'lon")}</span>
          </div>
          <span class="ann-date">${esc(a.date || "")}</span>
        </div>
        <h4>${esc(a.title)}</h4>
        <p class="ann-body">${esc(a.body)}</p>
        ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-outline-sm" data-edit-ann="${a.id}">Tahrirlash</button><button type="button" class="btn-danger-sm" data-del-ann="${a.id}">O'chirish</button></div>` : ""}
      </article>`
      )
      .join("");

    if (isManager) {
      grid.querySelectorAll("[data-edit-ann]").forEach((btn) => btn.addEventListener("click", () => openAnnouncementModal(Number(btn.dataset.editAnn))));
      grid.querySelectorAll("[data-del-ann]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu e'lonni o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/announcements/${btn.dataset.delAnn}`, { method: "DELETE" });
          state.announcements = res.announcements || [];
          renderAnnouncements();
          await renderHome();
        });
      });
    }
  }

  function openAnnouncementModal(id = null) {
    const form = document.getElementById("announcement-form");
    form.reset();
    document.getElementById("ann-error").classList.add("hidden");
    const item = id ? state.announcements.find((x) => x.id === id) : null;
    document.getElementById("ann-modal-title").textContent = item ? "E'lonni tahrirlash" : "Yangi e'lon qo'shish";
    document.getElementById("ann-id").value = item ? String(item.id) : "";
    document.getElementById("ann-title").value = item ? item.title : "";
    document.getElementById("ann-category").value = item ? item.category : "E'lon";
    document.getElementById("ann-date").value = item && item.date ? item.date : new Date().toISOString().slice(0, 10);
    document.getElementById("ann-body").value = item ? item.body : "";
    document.getElementById("ann-pinned").checked = Boolean(item && item.is_pinned);
    openModal("announcement-modal");
  }

  document.getElementById("open-add-announcement-btn")?.addEventListener("click", () => openAnnouncementModal(null));

  document.getElementById("announcement-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("ann-error");
    const submitBtn = document.getElementById("ann-submit-btn");
    errEl.classList.add("hidden");
    const id = document.getElementById("ann-id").value;
    const payload = {
      title: document.getElementById("ann-title").value.trim(),
      category: document.getElementById("ann-category").value.trim() || "E'lon",
      date: document.getElementById("ann-date").value,
      body: document.getElementById("ann-body").value.trim(),
      is_pinned: document.getElementById("ann-pinned").checked,
    };
    submitBtn.disabled = true;
    submitBtn.textContent = "Saqlanmoqda...";
    try {
      const res = id
        ? await apiFetch(`/api/announcements/${id}`, { method: "PUT", body: JSON.stringify(payload) })
        : await apiFetch("/api/announcements", { method: "POST", body: JSON.stringify(payload) });
      state.announcements = res.announcements || [];
      renderAnnouncements();
      await renderHome();
      closeModal("announcement-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Saqlash";
    }
  });

  // -- 2B. YUTUQLAR --
  async function renderAchievements() {
    updateNewsTabCounts();
    const grid = document.getElementById("achievements-grid");
    if (!grid) return;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    if (!state.achievements.length) {
      grid.innerHTML = `<div class="card" style="color:var(--text-soft);">Hozircha yutuqlar kiritilmagan.</div>`;
      return;
    }
    const resolved = await Promise.all(
      state.achievements.map(async (item) => ({
        ...item,
        _src: item.image_path ? await resolveMediaPath(item.image_path, "photo") : "",
      }))
    );
    grid.innerHTML = resolved
      .map(
        (a) => `
      <article class="achievement-card">
        ${a._src ? `<div class="ach-img-wrap" data-ach-photo="${a.id}"><img src="${esc(a._src)}" alt="${esc(a.title)}" loading="lazy" /><span class="ach-level-pill">${esc(a.level || "Yutuq")}</span></div>` : ""}
        <div class="ach-card-body">
          <div class="ach-meta-row">
            <span class="ach-recipient">🏆 ${esc(a.recipient || "49-maktab")}</span>
            <span class="ann-date">${esc(a.date || "")}</span>
          </div>
          <h4>${esc(a.title)}</h4>
          <p>${esc(a.description)}</p>
          ${!a._src ? `<span class="ann-cat-pill" style="align-self:flex-start;">${esc(a.level || "Yutuq")}</span>` : ""}
          ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-outline-sm" data-edit-ach="${a.id}">Tahrirlash</button><button type="button" class="btn-danger-sm" data-del-ach="${a.id}">O'chirish</button></div>` : ""}
        </div>
      </article>`
      )
      .join("");

    grid.querySelectorAll("[data-ach-photo]").forEach((el) => {
      el.addEventListener("click", () => {
        const photos = resolved.filter((x) => x._src);
        const idx = photos.findIndex((p) => String(p.id) === el.dataset.achPhoto);
        openLightbox(photos.map((p) => ({ image_path: p._src, title: p.title, description: p.description })), Math.max(0, idx));
      });
    });

    if (isManager) {
      grid.querySelectorAll("[data-edit-ach]").forEach((btn) => btn.addEventListener("click", () => openAchievementModal(Number(btn.dataset.editAch))));
      grid.querySelectorAll("[data-del-ach]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu yutuqni o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/achievements/${btn.dataset.delAch}`, { method: "DELETE" });
          state.achievements = res.achievements || [];
          await renderAchievements();
        });
      });
    }
  }

  function openAchievementModal(id = null) {
    document.getElementById("achievement-form").reset();
    document.getElementById("ach-error").classList.add("hidden");
    const item = id ? state.achievements.find((x) => x.id === id) : null;
    document.getElementById("ach-modal-title").textContent = item ? "Yutuqni tahrirlash" : "Yangi yutuq qo'shish";
    document.getElementById("ach-id").value = item ? String(item.id) : "";
    document.getElementById("ach-title").value = item ? item.title : "";
    document.getElementById("ach-recipient").value = item ? item.recipient : "";
    document.getElementById("ach-level").value = item ? item.level : "Tuman bosqichi";
    document.getElementById("ach-date").value = item && item.date ? item.date : new Date().toISOString().slice(0, 10);
    document.getElementById("ach-desc").value = item ? item.description : "";
    openModal("achievement-modal");
  }

  document.getElementById("open-add-achievement-btn")?.addEventListener("click", () => openAchievementModal(null));

  document.getElementById("achievement-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("ach-error");
    const submitBtn = document.getElementById("ach-submit-btn");
    errEl.classList.add("hidden");
    const idStr = document.getElementById("ach-id").value;
    const title = document.getElementById("ach-title").value.trim();
    const recipient = document.getElementById("ach-recipient").value.trim();
    const level = document.getElementById("ach-level").value.trim() || "Tuman bosqichi";
    const date = document.getElementById("ach-date").value;
    const description = document.getElementById("ach-desc").value.trim();
    const file = document.getElementById("ach-file").files[0];

    submitBtn.disabled = true;
    submitBtn.textContent = "Saqlanmoqda...";
    try {
      if (useStaticMode) {
        const store = loadLocalStore();
        if (!Array.isArray(store.achievements)) store.achievements = [];
        const existing = idStr ? store.achievements.find((x) => x.id === Number(idStr)) : null;
        const itemId = existing ? existing.id : Date.now();
        let savedPath = existing ? existing.image_path || "" : "";
        const extraFiles = {};

        if (file) {
          if (!file.type.startsWith("image/")) throw new Error("Faqat rasm faylini yuklang.");
          if (getGitHubToken()) {
            const ext = (file.name.split(".").pop() || "jpg").toLowerCase().replace(/[^a-z0-9]/g, "") || "jpg";
            const repoPath = `uploads/ach_${itemId}.${ext}`;
            extraFiles[repoPath] = await fileToBase64Content(file);
            savedPath = repoPath;
          } else {
            const key = `ach_${itemId}`;
            await saveBlobToIDB(key, file);
            savedPath = `idb://${key}`;
          }
        }

        if (existing) {
          existing.title = title;
          existing.recipient = recipient;
          existing.level = level;
          existing.date = date;
          existing.description = description;
          existing.image_path = savedPath;
          addAudit(store, "ACHIEVEMENT_UPDATE", state.user.username, `Yutuq tahrirlandi: ${title}`, "info");
        } else {
          store.achievements.unshift({
            id: itemId,
            title,
            recipient,
            level,
            date,
            description,
            image_path: savedPath,
            created_at: Math.floor(Date.now() / 1000),
          });
          addAudit(store, "ACHIEVEMENT_ADD", state.user.username, `Yangi yutuq: ${title}`, "info");
        }
        saveLocalStore(store);
        await syncStoreToGitHub(store, `${existing ? "Update" : "Add"} achievement: ${title}`, extraFiles);
        state.achievements = store.achievements;
      } else {
        const media_data = file ? await fileToDataUrl(file) : "";
        const payload = { title, recipient, level, date, description, media_data };
        const res = idStr
          ? await apiFetch(`/api/achievements/${idStr}`, { method: "PUT", body: JSON.stringify(payload) })
          : await apiFetch("/api/achievements", { method: "POST", body: JSON.stringify(payload) });
        state.achievements = res.achievements || [];
      }
      await renderAchievements();
      closeModal("achievement-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Saqlash";
    }
  });

  // -- 2C. INSTAGRAM VIDEOLARI VA REELS --
  function parseInstagramLink(rawUrl) {
    const u = String(rawUrl || "").trim();
    if (!u) return { shortcode: "", kind: "reel" };
    const m = u.match(/instagram\.com\/(?:[^/]+\/)?(reel|reels|p|tv)\/([A-Za-z0-9_-]+)/i);
    if (!m) return { shortcode: "", kind: "reel" };
    const kind = m[1].toLowerCase() === "p" ? "p" : "reel";
    return { shortcode: m[2], kind };
  }

  async function renderInstagram() {
    updateNewsTabCounts();
    const grid = document.getElementById("instagram-grid");
    if (!grid) return;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const profileUrl = state.school.instagram_url || "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw";

    if (!state.instagramPosts.length) {
      grid.innerHTML = `<div class="card" style="color:var(--text-soft);">Hozircha Instagram videolari qo'shilmagan. Admin "+ Instagram video qo'shish" tugmasi orqali Instagram Reel havolasini yoki videosini joylashi mumkin.</div>`;
      return;
    }

    const resolved = await Promise.all(
      state.instagramPosts.map(async (ig) => ({
        ...ig,
        _videoSources: ig.media_path ? await resolveVideoSources(ig.media_path) : [],
        _poster: ig.poster_path ? await resolveMediaPath(ig.poster_path, "photo") : "",
      }))
    );

    grid.innerHTML = resolved
      .map((ig) => {
        const parsed = ig.shortcode ? { shortcode: ig.shortcode, kind: ig.embed_kind || "reel" } : parseInstagramLink(ig.post_url);
        let mediaHtml = "";
        if (parsed.shortcode) {
          const embedSrc = `https://www.instagram.com/${parsed.kind}/${encodeURIComponent(parsed.shortcode)}/embed/captioned/`;
          mediaHtml = `<div class="ig-media-box"><iframe class="ig-embed-frame" src="${embedSrc}" title="${esc(ig.title)}" loading="lazy" allowtransparency="true" allowfullscreen></iframe></div>`;
        } else if (ig._videoSources.length) {
          const sourcesHtml = ig._videoSources
            .map((src) => {
              const mime = src.toLowerCase().endsWith(".webm") ? "video/webm" : "video/mp4";
              return `<source src="${esc(src)}" type="${mime}" />`;
            })
            .join("");
          mediaHtml = `<div class="ig-media-box"><video controls playsinline preload="metadata" ${ig._poster ? `poster="${esc(ig._poster)}"` : ""}>${sourcesHtml}Brauzeringiz video ijrosini qo'llab-quvvatlamaydi.</video></div>`;
        }
        const openLink = ig.post_url || profileUrl;
        return `
        <article class="ig-video-card">
          <div class="ig-card-head">
            <div class="ig-card-user">
              <div class="ig-mini-avatar"><img src="logo-49.svg" alt="@49_maktab_ellikqala" /></div>
              <div>
                <strong>@49_maktab_ellikqala</strong>
                <span>${esc(ig.event_date || "49-maktab Instagram")}</span>
              </div>
            </div>
            <a class="ig-inline-link" style="font-size:12.5px;" href="${esc(openLink)}" target="_blank" rel="noopener noreferrer">Instagram →</a>
          </div>
          ${mediaHtml}
          <div class="ig-card-footer">
            <h4>${esc(ig.title)}</h4>
            ${ig.caption ? `<p>${esc(ig.caption)}</p>` : ""}
            <div class="ig-card-link-row">
              <a class="ig-inline-link" style="font-size:13px;" href="${esc(openLink)}" target="_blank" rel="noopener noreferrer">Instagram'da ko'rish →</a>
              ${isManager ? `<button type="button" class="btn-danger-sm" data-del-ig="${ig.id}">O'chirish</button>` : ""}
            </div>
          </div>
        </article>`;
      })
      .join("");

    if (isManager) {
      grid.querySelectorAll("[data-del-ig]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu Instagram videosini saytdan o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/instagram/${btn.dataset.delIg}`, { method: "DELETE" });
          state.instagramPosts = res.instagram_posts || [];
          await renderInstagram();
        });
      });
    }
  }

  document.getElementById("open-add-instagram-btn")?.addEventListener("click", () => {
    document.getElementById("instagram-form").reset();
    document.getElementById("ig-error").classList.add("hidden");
    document.getElementById("ig-date").value = new Date().toISOString().slice(0, 10);
    openModal("instagram-modal");
  });

  document.getElementById("instagram-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("ig-error");
    const submitBtn = document.getElementById("ig-submit-btn");
    errEl.classList.add("hidden");

    const title = document.getElementById("ig-title").value.trim();
    const postUrl = document.getElementById("ig-url").value.trim();
    const file = document.getElementById("ig-file").files[0];
    const eventDate = document.getElementById("ig-date").value;
    const caption = document.getElementById("ig-caption").value.trim();
    const parsed = parseInstagramLink(postUrl);

    if (!parsed.shortcode && !file) {
      errEl.textContent = "Instagram Reel/Post havolasini (masalan: https://www.instagram.com/reel/...) kiriting yoki MP4 video fayl tanlang.";
      errEl.classList.remove("hidden");
      return;
    }
    if (file && file.size > 50 * 1024 * 1024) {
      errEl.textContent = `Video hajmi 50 MB dan kichik bo'lishi kerak (${(file.size / 1048576).toFixed(1)} MB).`;
      errEl.classList.remove("hidden");
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Saqlanmoqda...";
    try {
      if (useStaticMode) {
        const store = loadLocalStore();
        if (!Array.isArray(store.instagram_posts)) store.instagram_posts = [];
        const id = Date.now();
        let savedPath = "";
        const extraFiles = {};
        if (file) {
          const lowerName = (file.name || "").toLowerCase();
          if (getGitHubToken()) {
            const ext = (lowerName.split(".").pop() || "mp4").replace(/[^a-z0-9]/g, "") || "mp4";
            const repoPath = `uploads/ig_${id}.${ext}`;
            extraFiles[repoPath] = await fileToBase64Content(file);
            try { await saveBlobToIDB(`ig_${id}`, file); } catch { /* ignore */ }
            savedPath = repoPath;
          } else {
            const key = `ig_${id}`;
            await saveBlobToIDB(key, file);
            savedPath = `idb://${key}`;
          }
        }
        store.instagram_posts.unshift({
          id,
          title,
          post_url: postUrl || state.school.instagram_url || "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw",
          shortcode: parsed.shortcode,
          embed_kind: parsed.kind,
          media_type: "video",
          media_path: savedPath,
          poster_path: "entrance.jpg",
          event_date: eventDate,
          caption: caption || "@49_maktab_ellikqala rasmiy Instagram videosi",
          created_at: Math.floor(Date.now() / 1000),
        });
        addAudit(store, "INSTAGRAM_ADD", state.user.username, `Instagram videosi qo'shildi: ${title}`, "info");
        saveLocalStore(store);
        await syncStoreToGitHub(store, `Add Instagram video: ${title}`, extraFiles);
        state.instagramPosts = store.instagram_posts;
      } else {
        const media_data = file ? await fileToDataUrl(file) : "";
        const res = await apiFetch("/api/instagram", {
          method: "POST",
          body: JSON.stringify({
            title,
            post_url: postUrl,
            shortcode: parsed.shortcode,
            embed_kind: parsed.kind,
            event_date: eventDate,
            caption,
            media_data,
          }),
        });
        state.instagramPosts = res.instagram_posts || [];
      }
      await renderInstagram();
      closeModal("instagram-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Saytga joylash";
    }
  });

  // ---- 2D. TO'GARAKLAR ----
  function renderClubs() {
    const grid = document.getElementById("clubs-grid");
    if (!grid) return;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    if (!state.clubs.length) {
      grid.innerHTML = `<div class="card" style="color:var(--text-soft);">Hozircha to'garaklar ro'yxati bo'sh.</div>`;
      return;
    }
    grid.innerHTML = state.clubs
      .map((c) => {
        const colorCls = ["blue", "emerald", "indigo", "amber"].includes(c.accent_color) ? `club-${c.accent_color}` : "club-blue";
        return `
        <article class="club-card ${colorCls}">
          <div class="club-card-top">
            <div>
              <h4 class="club-subject-title">${esc(c.subject)}</h4>
              <span style="font-size:12.5px;color:var(--text-soft);font-weight:600;">Fan to'garagi</span>
            </div>
            <span class="club-grade-pill">${esc(c.grades)}</span>
          </div>
          <div class="club-card-body">
            <div class="club-info-list">
              <div class="club-info-row">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                <span><span class="club-info-label">O'qituvchi:</span> <strong>${esc(c.teacher_name)}</strong></span>
              </div>
              <div class="club-info-row">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>
                <span><span class="club-info-label">Kunlari:</span> <strong>${esc(c.days)}</strong></span>
              </div>
              <div class="club-info-row">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                <span><span class="club-info-label">Vaqti:</span> <strong>${esc(c.time_range)}</strong></span>
              </div>
            </div>
            ${c.description ? `<p class="club-desc">${esc(c.description)}</p>` : ""}
            ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-outline-sm" data-edit-club="${c.id}">Tahrirlash</button><button type="button" class="btn-danger-sm" data-del-club="${c.id}">O'chirish</button></div>` : ""}
          </div>
        </article>`;
      })
      .join("");

    if (isManager) {
      grid.querySelectorAll("[data-edit-club]").forEach((btn) => btn.addEventListener("click", () => openClubModal(Number(btn.dataset.editClub))));
      grid.querySelectorAll("[data-del-club]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu to'garakni o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/clubs/${btn.dataset.delClub}`, { method: "DELETE" });
          state.clubs = res.clubs || [];
          renderClubs();
          await renderHome();
        });
      });
    }
  }

  function openClubModal(id = null) {
    document.getElementById("club-form").reset();
    document.getElementById("club-error").classList.add("hidden");
    const c = id ? state.clubs.find((x) => x.id === id) : null;
    document.getElementById("club-modal-title").textContent = c ? "To'garakni tahrirlash" : "Yangi to'garak qo'shish";
    document.getElementById("club-id").value = c ? String(c.id) : "";
    document.getElementById("club-subject").value = c ? c.subject : "";
    document.getElementById("club-teacher").value = c ? c.teacher_name : "";
    document.getElementById("club-days").value = c ? c.days : "";
    document.getElementById("club-time").value = c ? c.time_range : "";
    document.getElementById("club-grades").value = c ? c.grades : "";
    document.getElementById("club-color").value = c ? c.accent_color || "blue" : "blue";
    document.getElementById("club-desc").value = c ? c.description || "" : "";
    openModal("club-modal");
  }

  document.getElementById("open-add-club-btn")?.addEventListener("click", () => openClubModal(null));

  document.getElementById("club-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("club-error");
    const submitBtn = document.getElementById("club-submit-btn");
    errEl.classList.add("hidden");
    const id = document.getElementById("club-id").value;
    const payload = {
      subject: document.getElementById("club-subject").value.trim(),
      teacher_name: document.getElementById("club-teacher").value.trim(),
      days: document.getElementById("club-days").value.trim(),
      time_range: document.getElementById("club-time").value.trim(),
      grades: document.getElementById("club-grades").value.trim(),
      accent_color: document.getElementById("club-color").value,
      description: document.getElementById("club-desc").value.trim(),
    };
    submitBtn.disabled = true;
    submitBtn.textContent = "Saqlanmoqda...";
    try {
      const res = id
        ? await apiFetch(`/api/clubs/${id}`, { method: "PUT", body: JSON.stringify(payload) })
        : await apiFetch("/api/clubs", { method: "POST", body: JSON.stringify(payload) });
      state.clubs = res.clubs || [];
      renderClubs();
      await renderHome();
      closeModal("club-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Saqlash";
    }
  });

  // ---- 3. Rahbariyat va O'qituvchilar Portretlari (v18) ----
  const TEACHER_PORTRAIT_PROFILES = [
    { tokens: ["matniyazov", "muzaffar"], photo: "t_matniyazov_m.jpg", subject: "O'TIBDO' (Direktor o'rinbosari), O'qituvchi" },
    { tokens: ["abdraimov"], photo: "t_abduraimov_g.jpg", subject: "MMIBDO' (Direktor o'rinbosari), O'qituvchi" },
    { tokens: ["abduraimov"], photo: "t_abduraimov_g.jpg", subject: "MMIBDO' (Direktor o'rinbosari), O'qituvchi" },
    { tokens: ["iskandarov", "xasan"], photo: "t_iskandarov_xas.jpg", subject: "Kimyo fani o'qituvchisi" },
    { tokens: ["doshanov"], photo: "t_doshanov_n.jpg", subject: "Matematika fani o'qituvchisi" },
    { tokens: ["do'shanov"], photo: "t_doshanov_n.jpg", subject: "Matematika fani o'qituvchisi" },
    { tokens: ["ayitbayeva"], photo: "t_ayitbayeva_f.jpg", subject: "Ona tili va adabiyot fani o'qituvchisi" },
    { tokens: ["nurimova"], photo: "t_nurimova_m.jpg", subject: "Biologiya fani o'qituvchisi" },
    { tokens: ["yerimbetova"], photo: "t_yerimbetova_n.jpg", subject: "Rus tili fani o'qituvchisi" },
    { tokens: ["rsnazarova"], photo: "t_rsnazarova_g.jpg", subject: "Qoraqalpoq tili fani o'qituvchisi" },
    { tokens: ["sherniyazova"], photo: "t_sherniyazova_g.jpg", subject: "Qoraqalpoq tili fani o'qituvchisi" },
    { tokens: ["atadjanov"], photo: "t_atadjanov_i.jpg", subject: "ChQBT fani o'qituvchisi, Boshqaruv xodimi" },
    { tokens: ["atajanov"], photo: "t_atadjanov_i.jpg", subject: "ChQBT fani o'qituvchisi, Boshqaruv xodimi" },
    { tokens: ["kilichev"], photo: "t_kilichev_i.jpg", subject: "Informatika fani o'qituvchisi" },
    { tokens: ["ayitov", "javlonbek"], photo: "t_ayitov_j.jpg", subject: "Tarix fani o'qituvchisi" },
    { tokens: ["ayitboyev", "javlonbek"], photo: "t_ayitov_j.jpg", subject: "Tarix fani o'qituvchisi" },
    { tokens: ["iskandarova", "inabat"], photo: "t_iskandarova_i.jpg", subject: "Huquq fani o'qituvchisi" },
    { tokens: ["iskandarov", "xusin"], photo: "t_iskandarov_xus.jpg", subject: "Fizika fani o'qituvchisi" },
    { tokens: ["iskandarov", "mansurbek"], photo: "t_iskandarov_m.jpg", subject: "Jismoniy tarbiya fani o'qituvchisi" },
    { tokens: ["iskandarov", "ravshanbek"], photo: "t_iskandarov_r.jpg", subject: "Jismoniy tarbiya fani o'qituvchisi" },
    { tokens: ["qaribayev", "azizbek"], photo: "t_qaribayev_a.jpg", subject: "Geografiya fani o'qituvchisi" },
    { tokens: ["karimboyev", "azizbek"], photo: "t_qaribayev_a.jpg", subject: "Geografiya fani o'qituvchisi" },
    { tokens: ["ибрагимова", "мухлиса"], photo: "t_ibragimova_m.jpg", subject: "Rus tili fani o'qituvchisi" },
    { tokens: ["ibragimova", "muxlisa"], photo: "t_ibragimova_m.jpg", subject: "Rus tili fani o'qituvchisi" },
    { tokens: ["iskandarova", "nazakat"], photo: "t_iskandarova_n.jpg", subject: "Boshlang'ich ta'lim o'qituvchisi" },
    { tokens: ["yusupova", "bibisara"], photo: "t_yusupova_b.jpg", subject: "Boshlang'ich ta'lim o'qituvchisi" },
    { tokens: ["reimov", "rustam"], photo: "t_reimov_r.jpg", subject: "Boshlang'ich ta'lim o'qituvchisi" },
    { tokens: ["alimov", "elyor"], photo: "t_alimov_e.jpg", subject: "Direktor" },
    { tokens: ["matsapayev", "bekzod"], photo: "t_matsapayev_b.jpg", subject: "Tizim administratori" },
    { tokens: ["reimova", "gulzira"], photo: "t_reimova_g.jpg", subject: "Boshlang'ich ta'lim o'qituvchisi" },
    { tokens: ["allabergenova", "nasiba"], photo: "t_allabergenova_n.jpg", subject: "Boshlang'ich ta'lim o'qituvchisi" },
    { tokens: ["ibragimov", "jurabek"], photo: "t_ibragimov_j.jpg", subject: "O'qituvchi" },
    { tokens: ["reyimbayeva", "muyassar"], photo: "t_reyimbayeva_m.jpg", subject: "Algebra va Geometriya fani o'qituvchisi" },
    { tokens: ["jumanazarova", "dinara"], photo: "t_jumanazarova_d.jpg", subject: "Ingliz tili fani o'qituvchisi" },
    { tokens: ["ruzumbetova", "dilbar"], photo: "t_ruzumbetova_d.jpg", subject: "Ona tili va adabiyot fani o'qituvchisi" },
    { tokens: ["to'raboyev", "nodirbek"], photo: "t_toraboyev_n.jpg", subject: "Ingliz tili fani o'qituvchisi" },
    { tokens: ["toraboyev", "nodirbek"], photo: "t_toraboyev_n.jpg", subject: "Ingliz tili fani o'qituvchisi" },
    { tokens: ["ibragimov", "muslimbek"], photo: "t_ibragimov_mus.jpg", subject: "Rus tili fani o'qituvchisi" },
  ];

  const GENERIC_TEACHER_SUBJECTS = new Set([
    "",
    "o'qituvchi",
    "direktor o'rinbosari, o'qituvchi",
    "boshqaruv xodimi, o'qituvchi",
  ]);

  function getTeacherProfile(fullName) {
    const norm = String(fullName || "")
      .toLowerCase()
      .replace(/['`’‘ʻʼ]/g, "'");
    for (const p of TEACHER_PORTRAIT_PROFILES) {
      if (p.tokens.every((tok) => norm.includes(tok))) return p;
    }
    return null;
  }

  function enrichTeacher(t) {
    if (!t) return t;
    const prof = getTeacherProfile(t.full_name);
    if (!prof) return t;
    const normSubj = String(t.subject || "").trim().toLowerCase().replace(/['`’‘ʻʼ]/g, "'");
    return {
      ...t,
      photo: t.photo || prof.photo,
      subject: GENERIC_TEACHER_SUBJECTS.has(normSubj) ? prof.subject : t.subject,
    };
  }

  function enrichLeader(p) {
    if (!p) return p;
    const prof = getTeacherProfile(p.full_name);
    if (!prof) return p;
    return { ...p, photo: p.photo || prof.photo };
  }

  function renderLeadership() {
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const grid = document.getElementById("leadership-grid");
    const leaders = state.leadership.map(enrichLeader);
    const photoItems = leaders
      .filter((x) => x.photo)
      .map((x) => ({ image_path: x.photo, title: x.full_name, description: x.position }));
    grid.innerHTML = leaders
      .map((p) => {
        const extraClass = p.category === "Direktor" ? "is-director" : p.position.toLowerCase().includes("administrator") ? "is-admin" : "";
        const photoIdx = p.photo ? photoItems.findIndex((item) => item.title === p.full_name) : -1;
        const avatarHtml = p.photo
          ? `<div class="leader-avatar has-photo" data-lead-photo="${photoIdx}" title="Rasmni kattalashtirib ko'rish"><img src="${esc(p.photo)}?v=20" alt="${esc(p.full_name)}" loading="lazy" /></div>`
          : `<div class="leader-avatar">${esc(getInitials(p.full_name))}</div>`;
        return `
        <article class="leader-card ${extraClass}">
          <div class="leader-top">
            ${avatarHtml}
            <div><span class="leader-role-pill">${esc(p.position)}</span><h4 class="leader-name">${esc(p.full_name)}</h4></div>
          </div>
          <p class="leader-bio">${esc(p.bio)}</p>
          <div class="leader-phone">Aloqa: ${esc(p.phone || "+998 88 654 30 06")}</div>
          ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-outline-sm" data-edit-lead="${p.id}">Tahrirlash</button><button type="button" class="btn-danger-sm" data-del-lead="${p.id}">O'chirish</button></div>` : ""}
        </article>`;
      })
      .join("");
    grid.querySelectorAll("[data-lead-photo]").forEach((el) => {
      el.addEventListener("click", () => openLightbox(photoItems, Number(el.dataset.leadPhoto)));
    });
    if (isManager) {
      grid.querySelectorAll("[data-edit-lead]").forEach((btn) => btn.addEventListener("click", () => openEditLeadership(Number(btn.dataset.editLead))));
      grid.querySelectorAll("[data-del-lead]").forEach((btn) => btn.addEventListener("click", () => handleDeleteLeadership(Number(btn.dataset.delLead))));
    }
    if (currentScript === "reformed") scheduleScriptRefresh();
  }

  document.getElementById("open-add-leadership-btn")?.addEventListener("click", () => {
    document.getElementById("lead-modal-title").textContent = "Yangi rahbariyat a'zosi qo'shish";
    document.getElementById("lf-id").value = "";
    document.getElementById("lf-fullname").value = "";
    document.getElementById("lf-position").value = "";
    document.getElementById("lf-phone").value = "";
    document.getElementById("lf-bio").value = "";
    document.getElementById("lf-error").classList.add("hidden");
    openModal("leadership-modal");
  });

  function openEditLeadership(id) {
    const p = state.leadership.find((x) => x.id === id);
    if (!p) return;
    document.getElementById("lead-modal-title").textContent = "Rahbariyat ma'lumotini tahrirlash";
    document.getElementById("lf-id").value = String(p.id);
    document.getElementById("lf-fullname").value = p.full_name;
    document.getElementById("lf-position").value = p.position;
    document.getElementById("lf-phone").value = p.phone || "";
    document.getElementById("lf-bio").value = p.bio || "";
    document.getElementById("lf-error").classList.add("hidden");
    openModal("leadership-modal");
  }

  document.getElementById("leadership-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("lf-error");
    errEl.classList.add("hidden");
    const id = document.getElementById("lf-id").value;
    const payload = {
      full_name: document.getElementById("lf-fullname").value.trim(),
      position: document.getElementById("lf-position").value.trim(),
      phone: document.getElementById("lf-phone").value.trim(),
      bio: document.getElementById("lf-bio").value.trim(),
    };
    try {
      const res = id ? await apiFetch(`/api/leadership/${id}`, { method: "PUT", body: JSON.stringify(payload) }) : await apiFetch("/api/leadership", { method: "POST", body: JSON.stringify(payload) });
      state.leadership = res.leadership || state.leadership;
      renderLeadership();
      closeModal("leadership-modal");
    } catch (err) { errEl.textContent = err.message; errEl.classList.remove("hidden"); }
  });

  async function handleDeleteLeadership(id) {
    if (!window.confirm("Ushbu rahbariyat a'zosini o'chirishni tasdiqlaysizmi?")) return;
    try { const res = await apiFetch(`/api/leadership/${id}`, { method: "DELETE" }); state.leadership = res.leadership || []; renderLeadership(); } catch (err) { window.alert(err.message); }
  }

  // ---- 4. O'qituvchilar ----
  const teacherSearchInput = document.getElementById("teacher-search");
  teacherSearchInput.addEventListener("input", renderTeachers);

  function renderTeachers() {
    const query = teacherSearchInput.value.trim().toLowerCase();
    const enrichedAll = state.teachers.map(enrichTeacher);
    const totalWithPhotos = enrichedAll.filter((t) => Boolean(t.photo)).length;
    const filtered = enrichedAll.filter(
      (t) =>
        t.full_name.toLowerCase().includes(query) ||
        t.subject.toLowerCase().includes(query) ||
        t.category.toLowerCase().includes(query)
    );
    document.getElementById("teachers-count-badge").textContent = `Jami: ${state.school.total_teachers || "43"} nafar • Rasmli: ${totalWithPhotos} nafar`;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const container = document.getElementById("teachers-list");
    if (!filtered.length) {
      container.innerHTML = `<div style="padding:20px;text-align:center;color:var(--text-soft);grid-column:1 / -1;">Mos o'qituvchi topilmadi.</div>`;
      return;
    }
    const photoItems = filtered
      .filter((t) => t.photo)
      .map((t) => ({ image_path: t.photo, title: t.full_name, description: `${t.subject} • ${t.category}` }));
    container.innerHTML = filtered
      .map((t, idx) => {
        const photoIdx = t.photo ? photoItems.findIndex((item) => item.image_path === t.photo && item.title === t.full_name) : -1;
        const isGeneric = t.subject.trim().toLowerCase() === "o'qituvchi";
        const avatarBlock = t.photo
          ? `<div class="teacher-photo-wrap" data-teacher-photo="${photoIdx}" title="Rasmni kattalashtirib ko'rish"><img src="${esc(t.photo)}?v=20" alt="${esc(t.full_name)}" loading="lazy" /><span class="teacher-num-badge">${idx + 1}</span></div>`
          : `<div class="teacher-avatar-fallback"><span class="teacher-num-badge">${idx + 1}</span><span>${esc(getInitials(t.full_name))}</span></div>`;
        return `
      <div class="teacher-row ${t.photo ? "has-portrait" : ""}">
        <div class="teacher-main">
          ${avatarBlock}
          <div class="teacher-info">
            <span class="teacher-subject-pill ${isGeneric ? "is-generic" : ""}">${esc(t.subject)}</span>
            <div class="teacher-name">${esc(t.full_name)}</div>
            <div class="teacher-meta">${esc(t.category)}${t.experience_years ? ` • ${t.experience_years} yil staj` : ""}${t.phone ? ` • ${esc(t.phone)}` : ""}</div>
          </div>
        </div>
        ${isManager ? `<div class="teacher-actions"><button type="button" class="btn-outline-sm" data-edit-teacher="${t.id}">Tahrirlash</button><button type="button" class="btn-danger-sm" data-del-teacher="${t.id}">O'chirish</button></div>` : ""}
      </div>`;
      })
      .join("");
    container.querySelectorAll("[data-teacher-photo]").forEach((el) => {
      el.addEventListener("click", () => openLightbox(photoItems, Number(el.dataset.teacherPhoto)));
    });
    if (isManager) {
      container.querySelectorAll("[data-edit-teacher]").forEach((btn) => btn.addEventListener("click", () => openEditTeacher(Number(btn.dataset.editTeacher))));
      container.querySelectorAll("[data-del-teacher]").forEach((btn) => btn.addEventListener("click", () => handleDeleteTeacher(Number(btn.dataset.delTeacher))));
    }
    if (currentScript === "reformed") scheduleScriptRefresh();
  }

  document.getElementById("open-add-teacher-btn").addEventListener("click", () => {
    document.getElementById("teacher-modal-title").textContent = "Yangi o'qituvchi qo'shish";
    document.getElementById("tf-id").value = "";
    document.getElementById("tf-fullname").value = "";
    document.getElementById("tf-subject").value = "O'qituvchi";
    document.getElementById("tf-category").value = "Pedagog xodim";
    document.getElementById("tf-exp").value = "0";
    document.getElementById("tf-phone").value = "";
    document.getElementById("tf-error").classList.add("hidden");
    openModal("teacher-modal");
  });

  function openEditTeacher(id) {
    const raw = state.teachers.find((x) => x.id === id);
    if (!raw) return;
    const t = enrichTeacher(raw);
    document.getElementById("teacher-modal-title").textContent = "O'qituvchi ma'lumotini tahrirlash";
    document.getElementById("tf-id").value = String(t.id);
    document.getElementById("tf-fullname").value = t.full_name;
    document.getElementById("tf-subject").value = t.subject;
    document.getElementById("tf-category").value = t.category;
    document.getElementById("tf-exp").value = String(t.experience_years || 0);
    document.getElementById("tf-phone").value = t.phone || "";
    document.getElementById("tf-error").classList.add("hidden");
    openModal("teacher-modal");
  }

  document.getElementById("teacher-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("tf-error");
    errEl.classList.add("hidden");
    const id = document.getElementById("tf-id").value;
    const payload = {
      full_name: document.getElementById("tf-fullname").value.trim(),
      subject: document.getElementById("tf-subject").value.trim(),
      category: document.getElementById("tf-category").value.trim(),
      experience_years: Number(document.getElementById("tf-exp").value || 0),
      phone: document.getElementById("tf-phone").value.trim(),
    };
    try {
      const res = id ? await apiFetch(`/api/teachers/${id}`, { method: "PUT", body: JSON.stringify(payload) }) : await apiFetch("/api/teachers", { method: "POST", body: JSON.stringify(payload) });
      state.teachers = res.teachers;
      renderTeachers();
      closeModal("teacher-modal");
    } catch (err) { errEl.textContent = err.message; errEl.classList.remove("hidden"); }
  });

  async function handleDeleteTeacher(id) {
    if (!window.confirm("Ushbu o'qituvchini ro'yxatdan o'chirishni tasdiqlaysizmi?")) return;
    try { const res = await apiFetch(`/api/teachers/${id}`, { method: "DELETE" }); state.teachers = res.teachers; renderTeachers(); } catch (err) { window.alert(err.message); }
  }

  // ---- 5. Sinf xonalari va Galereya ----
  document.getElementById("gallery-filters").addEventListener("click", (e) => {
    const btn = e.target.closest(".filter-chip");
    if (!btn) return;
    state.galleryFilter = btn.dataset.cat;
    document.querySelectorAll("#gallery-filters .filter-chip").forEach((c) => c.classList.toggle("active", c === btn));
    renderGallery();
  });

  async function renderGallery() {
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const items = state.galleryFilter === "all" ? state.gallery : state.gallery.filter((g) => g.category === state.galleryFilter);
    const resolved = await Promise.all(items.map(async (item) => ({ ...item, _src: await resolveMediaPath(item.image_path) })));
    const grid = document.getElementById("gallery-grid");
    grid.innerHTML = resolved
      .map(
        (item, idx) => `
      <article class="gallery-card">
        <div class="gallery-img-wrap" data-gal-idx="${idx}"><img src="${esc(item._src)}" alt="${esc(item.title)}" loading="lazy" /><span class="gallery-cat-badge">${esc(item.category)}</span></div>
        <div class="gallery-card-body">
          <h4>${esc(item.title)}</h4>
          <p>${esc(item.description)}</p>
          ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-danger-sm" data-del-gal="${item.id}">O'chirish</button></div>` : ""}
        </div>
      </article>`
      )
      .join("");
    grid.querySelectorAll("[data-gal-idx]").forEach((el) => el.addEventListener("click", () => openLightbox(resolved.map((x) => ({ image_path: x._src, title: x.title, description: x.description })), Number(el.dataset.galIdx))));
    if (isManager) {
      grid.querySelectorAll("[data-del-gal]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu rasmni o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/gallery/${btn.dataset.delGal}`, { method: "DELETE" });
          state.gallery = res.gallery || [];
          await renderGallery();
          await renderHome();
        });
      });
    }
  }

  document.getElementById("open-upload-gallery-btn")?.addEventListener("click", () => {
    document.getElementById("gallery-upload-form").reset();
    document.getElementById("gal-error").classList.add("hidden");
    openModal("gallery-upload-modal");
  });

  document.getElementById("gallery-upload-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("gal-error");
    const submitBtn = document.getElementById("gal-submit-btn");
    errEl.classList.add("hidden");
    const file = document.getElementById("gal-file").files[0];
    const title = document.getElementById("gal-title").value.trim();
    const category = document.getElementById("gal-cat").value;
    const description = document.getElementById("gal-desc").value.trim();
    if (!file || !file.type.startsWith("image/")) {
      errEl.textContent = "Iltimos, rasm faylini tanlang.";
      errEl.classList.remove("hidden");
      return;
    }
    submitBtn.disabled = true;
    submitBtn.textContent = "Yuklanmoqda...";
    try {
      if (useStaticMode) {
        const id = Date.now();
        let savedPath = "";
        const extraFiles = {};
        if (getGitHubToken()) {
          const ext = (file.name.split(".").pop() || "jpg").toLowerCase().replace(/[^a-z0-9]/g, "") || "jpg";
          const repoPath = `uploads/gal_${id}.${ext}`;
          extraFiles[repoPath] = await fileToBase64Content(file);
          savedPath = repoPath;
        } else {
          const key = `gal_${id}`;
          await saveBlobToIDB(key, file);
          savedPath = `idb://${key}`;
        }
        const store = loadLocalStore();
        store.gallery.push({ id, title, category, description, image_path: savedPath });
        addAudit(store, "GALLERY_ADD", state.user.username, `Yangi sinf/maktab rasmi: ${title}`, "info");
        if (getGitHubToken()) {
          await syncStoreToGitHub(store, `Add gallery photo: ${title}`, extraFiles);
        } else {
          saveLocalStore(store);
        }
        state.gallery = store.gallery;
      } else {
        const dataUrl = await fileToDataUrl(file);
        const res = await apiFetch("/api/gallery", { method: "POST", body: JSON.stringify({ title, category, description, media_data: dataUrl }) });
        state.gallery = res.gallery || [];
      }
      await renderGallery();
      await renderHome();
      closeModal("gallery-upload-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Saqlash";
    }
  });

  // ---- 6. TADBIRLAR (Rasm + Video yuklash -> GitHub Cloud yoki Lokal) ----
  document.getElementById("events-filters")?.addEventListener("click", (e) => {
    const btn = e.target.closest(".filter-chip");
    if (!btn) return;
    state.eventsFilter = btn.dataset.evFilter;
    document.querySelectorAll("#events-filters .filter-chip").forEach((c) => c.classList.toggle("active", c === btn));
    renderEvents();
  });

  function openEventUploadModal(mediaType) {
    document.getElementById("event-upload-form").reset();
    document.getElementById("ev-error").classList.add("hidden");
    document.getElementById("ev-media-type").value = mediaType;
    document.getElementById("ev-date").value = new Date().toISOString().slice(0, 10);
    const fileInput = document.getElementById("ev-file");
    if (mediaType === "video") {
      document.getElementById("event-modal-title").textContent = "Tadbirga video yuklash";
      document.getElementById("ev-file-label").textContent = "Video faylini tanlang (MP4, WEBM — 24 MB gacha)";
      fileInput.accept = "video/mp4,video/webm,video/*";
    } else {
      document.getElementById("event-modal-title").textContent = "Tadbirga rasm yuklash";
      document.getElementById("ev-file-label").textContent = "Rasm faylini tanlang (JPG, PNG, WEBP)";
      fileInput.accept = "image/*";
    }
    openModal("event-upload-modal");
  }

  document.getElementById("open-upload-event-photo-btn")?.addEventListener("click", () => openEventUploadModal("photo"));
  document.getElementById("open-upload-event-video-btn")?.addEventListener("click", () => openEventUploadModal("video"));

  document.getElementById("event-upload-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("ev-error");
    const submitBtn = document.getElementById("ev-submit-btn");
    errEl.classList.add("hidden");

    const mediaType = document.getElementById("ev-media-type").value;
    const title = document.getElementById("ev-title").value.trim();
    const eventDate = document.getElementById("ev-date").value;
    const description = document.getElementById("ev-desc").value.trim();
    const file = document.getElementById("ev-file").files[0];

    if (!file) { errEl.textContent = "Iltimos, faylni tanlang."; errEl.classList.remove("hidden"); return; }
    const lowerName = (file.name || "").toLowerCase();
    const isPhotoFile = file.type.startsWith("image/") || /\.(jpg|jpeg|png|webp|gif)$/.test(lowerName);
    const isVideoFile = file.type.startsWith("video/") || /\.(mp4|webm|mov|m4v)$/.test(lowerName);
    if (mediaType === "photo" && !isPhotoFile) { errEl.textContent = "Faqat rasm faylini (JPG, PNG, WEBP) yuklang."; errEl.classList.remove("hidden"); return; }
    if (mediaType === "video" && !isVideoFile) { errEl.textContent = "Faqat video faylini (MP4, WEBM, MOV) yuklang."; errEl.classList.remove("hidden"); return; }
    if (file.size > 50 * 1024 * 1024) {
      errEl.textContent = `Fayl hajmi juda katta (${(file.size / 1048576).toFixed(1)} MB). 50 MB dan kichik fayl yuklang.`;
      errEl.classList.remove("hidden");
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = getGitHubToken()
      ? `GitHub'ga yuklanmoqda (${(file.size / 1048576).toFixed(1)} MB)...`
      : "Saqlanmoqda...";
    try {
      if (useStaticMode) {
        const id = Date.now();
        let savedPath = "";
        const extraFiles = {};
        if (getGitHubToken()) {
          const defExt = mediaType === "video" ? "mp4" : "jpg";
          const ext = (lowerName.split(".").pop() || defExt).replace(/[^a-z0-9]/g, "") || defExt;
          const repoPath = `uploads/ev_${id}.${ext}`;
          extraFiles[repoPath] = await fileToBase64Content(file);
          // Admin qurilmasida GitHub Pages 30s yangilanishini kutmasdan darhol o'ynashi uchun lokal keshga ham saqlaymiz
          try { await saveBlobToIDB(`ev_${id}`, file); } catch { /* ignore */ }
          savedPath = repoPath;
        } else {
          const key = `ev_${id}`;
          await saveBlobToIDB(key, file);
          savedPath = `idb://${key}`;
        }
        const store = loadLocalStore();
        store.events.unshift({
          id,
          title,
          media_type: mediaType,
          event_date: eventDate,
          description: description || "49-sonli maktab tadbiri.",
          media_path: savedPath,
          poster_path: mediaType === "video" ? "entrance.jpg" : "",
          created_at: Math.floor(Date.now() / 1000),
        });
        addAudit(store, "EVENT_ADD", state.user.username, `Yangi tadbir (${mediaType === "video" ? "video" : "rasm"}): ${title}`, "info");
        if (getGitHubToken()) {
          await syncStoreToGitHub(store, `Add event ${mediaType}: ${title}`, extraFiles);
        } else {
          saveLocalStore(store);
          showToast("Shu qurilmada saqlandi. Hammaga ko'rinishi uchun GitHub kalitini ulang.", "info");
        }
        state.events = store.events;
      } else {
        const dataUrl = await fileToDataUrl(file);
        const res = await apiFetch("/api/events", {
          method: "POST",
          body: JSON.stringify({ title, media_type: mediaType, event_date: eventDate, description, media_data: dataUrl }),
        });
        state.events = res.events || [];
      }
      await renderEvents();
      closeModal("event-upload-modal");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Yuklash va saqlash";
    }
  });

  async function renderEvents() {
    updateNewsTabCounts();
    const grid = document.getElementById("events-grid");
    if (!grid) return;
    const isManager = Boolean(state.user && (state.user.role === "admin" || state.user.role === "director"));
    const items = state.eventsFilter === "all" ? state.events : state.events.filter((ev) => ev.media_type === state.eventsFilter);
    if (!items.length) {
      grid.innerHTML = `<div class="card" style="color:var(--text-soft);">Ushbu bo'limda hozircha tadbirlar yo'q.</div>`;
      return;
    }

    const resolved = await Promise.all(
      items.map(async (ev) => ({
        ...ev,
        _src: ev.media_type === "video" ? "" : await resolveMediaPath(ev.media_path, "photo"),
        _videoSources: ev.media_type === "video" ? await resolveVideoSources(ev.media_path) : [],
        _poster: ev.poster_path ? await resolveMediaPath(ev.poster_path, "photo") : "",
      }))
    );

    const photoItems = resolved.filter((x) => x.media_type === "photo");

    grid.innerHTML = resolved
      .map((ev) => {
        const typeLabel = ev.media_type === "video" ? "Video" : "Rasm";
        const videoSourcesHtml = ev._videoSources
          .map((src) => {
            const mime = src.toLowerCase().endsWith(".webm") ? "video/webm" : "video/mp4";
            return `<source src="${esc(src)}" type="${mime}" />`;
          })
          .join("");
        const mediaHtml =
          ev.media_type === "video"
            ? `<div class="video-player-wrap"><video controls playsinline preload="metadata" ${ev._poster ? `poster="${esc(ev._poster)}"` : ""}>${videoSourcesHtml}Brauzeringiz video ijrosini qo'llab-quvvatlamaydi.</video></div>`
            : `<div class="event-photo-wrap" data-ev-photo-id="${ev.id}"><img src="${esc(ev._src)}" alt="${esc(ev.title)}" loading="lazy" /><span class="gallery-cat-badge">Rasm</span></div>`;
        return `
        <article class="event-card">
          ${mediaHtml}
          <div class="video-card-body">
            <div class="video-card-head">
              <h4>${esc(ev.title)}</h4>
              <span class="count-badge">${typeLabel}${ev.event_date ? ` • ${esc(ev.event_date)}` : ""}</span>
            </div>
            <p>${esc(ev.description)}</p>
            ${isManager ? `<div class="card-admin-bar"><button type="button" class="btn-danger-sm" data-del-ev="${ev.id}">O'chirish</button></div>` : ""}
          </div>
        </article>`;
      })
      .join("");

    grid.querySelectorAll("[data-ev-photo-id]").forEach((el) => {
      el.addEventListener("click", () => {
        const idx = photoItems.findIndex((p) => String(p.id) === el.dataset.evPhotoId);
        openLightbox(photoItems.map((p) => ({ image_path: p._src, title: p.title, description: p.description })), Math.max(0, idx));
      });
    });

    if (isManager) {
      grid.querySelectorAll("[data-del-ev]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!window.confirm("Ushbu tadbirni o'chirishni tasdiqlaysizmi?")) return;
          const res = await apiFetch(`/api/events/${btn.dataset.delEv}`, { method: "DELETE" });
          state.events = res.events || [];
          await renderEvents();
        });
      });
    }
  }

  // ---- Lightbox ----
  document.querySelectorAll("[data-lightbox]").forEach((el) => el.addEventListener("click", () => openLightbox([{ image_path: el.dataset.lightbox, title: el.dataset.caption || "" }], 0)));
  const lightbox = document.getElementById("lightbox");
  const lbImg = document.getElementById("lb-img");
  const lbCaption = document.getElementById("lb-caption");
  function openLightbox(items, index) { state.lightboxItems = items; state.lightboxIndex = index; updateLightbox(); lightbox.classList.remove("hidden"); }
  function updateLightbox() {
    const item = state.lightboxItems[state.lightboxIndex];
    if (!item) return;
    lbImg.src = item.image_path;
    lbImg.alt = item.title || "";
    lbCaption.textContent = `${item.title || ""}${item.description ? " — " + item.description : ""}`;
  }
  function closeLightbox() { lightbox.classList.add("hidden"); }
  document.getElementById("lb-close").addEventListener("click", closeLightbox);
  document.getElementById("lb-prev").addEventListener("click", () => { state.lightboxIndex = (state.lightboxIndex - 1 + state.lightboxItems.length) % state.lightboxItems.length; updateLightbox(); });
  document.getElementById("lb-next").addEventListener("click", () => { state.lightboxIndex = (state.lightboxIndex + 1) % state.lightboxItems.length; updateLightbox(); });
  lightbox.addEventListener("click", (e) => { if (e.target === lightbox) closeLightbox(); });
  document.addEventListener("keydown", (e) => {
    if (lightbox.classList.contains("hidden")) return;
    if (e.key === "Escape") closeLightbox();
    if (e.key === "ArrowLeft") document.getElementById("lb-prev").click();
    if (e.key === "ArrowRight") document.getElementById("lb-next").click();
  });

  // ---- 7. Lokatsiya ----
  function renderLocation() {
    const lat = state.school.location_lat || "41.572770";
    const lng = state.school.location_lng || "60.890981";
    document.getElementById("coords-text").textContent = `${lat}, ${lng}`;
    document.getElementById("google-maps-link").href = `https://www.google.com/maps/search/?api=1&query=${lat},${lng}`;
    document.getElementById("yandex-maps-link").href = `https://yandex.uz/maps/?pt=${lng},${lat}&z=17&l=sat,skl`;
  }

  document.getElementById("copy-coords-btn").addEventListener("click", async (e) => {
    const coords = document.getElementById("coords-text").textContent;
    try { await navigator.clipboard.writeText(coords); const orig = e.target.textContent; e.target.textContent = "Nusxalandi ✓"; setTimeout(() => (e.target.textContent = orig), 1800); }
    catch { window.prompt("Koordinatani nusxalang:", coords); }
  });

  // ---- 8. Murojaatlar ----
  document.getElementById("appeal-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("appeal-feedback");
    fb.className = "alert-box hidden";
    const payload = {
      sender_name: document.getElementById("appeal-name").value.trim(),
      phone: document.getElementById("appeal-phone").value.trim(),
      topic: document.getElementById("appeal-topic").value.trim(),
      message: document.getElementById("appeal-message").value.trim(),
    };
    try {
      const res = await apiFetch("/api/appeals", { method: "POST", body: JSON.stringify(payload) });
      fb.textContent = res.message;
      fb.className = "alert-box alert-success";
      e.target.reset();
      if (state.user && (state.user.role === "admin" || state.user.role === "director")) {
        const listRes = await apiFetch("/api/appeals");
        state.appeals = listRes.appeals || [];
        renderAppeals();
      }
    } catch (err) { fb.textContent = err.message; fb.className = "alert-box alert-error"; }
  });

  function renderAppeals() {
    const container = document.getElementById("appeals-list");
    if (!container) return;
    if (!state.appeals.length) {
      container.innerHTML = `<div style="color:var(--text-soft);font-size:13.5px;">Hozircha murojaatlar yo'q.</div>`;
      return;
    }
    container.innerHTML = state.appeals
      .map(
        (a) => `
      <div class="appeal-row">
        <div>
          <strong>${esc(a.topic)}</strong> — ${esc(a.sender_name)} (${esc(a.phone)})
          <div style="font-size:13px;color:var(--text-muted);margin-top:4px;">${esc(a.message)}</div>
          <div style="font-size:11.5px;color:var(--text-soft);margin-top:4px;">${formatTimestamp(a.created_at)}</div>
        </div>
        <select class="btn-outline-sm" data-appeal-status="${a.id}">
          <option value="Yangi" ${a.status === "Yangi" ? "selected" : ""}>Yangi</option>
          <option value="Ko'rib chiqilmoqda" ${a.status === "Ko'rib chiqilmoqda" ? "selected" : ""}>Ko'rib chiqilmoqda</option>
          <option value="Hal qilindi" ${a.status === "Hal qilindi" ? "selected" : ""}>Hal qilindi</option>
        </select>
      </div>`
      )
      .join("");
    container.querySelectorAll("[data-appeal-status]").forEach((sel) => {
      sel.addEventListener("change", async () => { await apiFetch(`/api/appeals/${sel.dataset.appealStatus}`, { method: "PUT", body: JSON.stringify({ status: sel.value }) }); });
    });
  }

  // ---- 9. Boshqaruv: Faqat Admin parol o'zgartirishi + Maktab ko'rsatkichlari + Audit ----
  function fillSchoolEditForm() {
    const f1 = document.getElementById("si-students");
    if (!f1) return;
    f1.value = state.school.total_students || "473";
    document.getElementById("si-teachers").value = state.school.total_teachers || "43";
    document.getElementById("si-deputies").value = state.school.deputy_directors || "2";
    const sf = document.getElementById("si-founded");
    if (sf) sf.value = state.school.founded_date || "01/09/1988";
    document.getElementById("si-phone1").value = state.school.phone_1 || "+998 88 654 30 06";
    const sp2 = document.getElementById("si-phone2");
    if (sp2) sp2.value = state.school.phone_2 || "+998 77 312 84 85";
  }

  document.getElementById("school-info-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("school-info-feedback");
    fb.className = "alert-box hidden";
    const payload = {
      total_students: document.getElementById("si-students").value.trim(),
      total_teachers: document.getElementById("si-teachers").value.trim(),
      deputy_directors: document.getElementById("si-deputies").value.trim(),
      founded_date: document.getElementById("si-founded")?.value.trim(),
      phone_1: document.getElementById("si-phone1").value.trim(),
      phone_2: document.getElementById("si-phone2")?.value.trim(),
    };
    try {
      const res = await apiFetch("/api/school", { method: "PUT", body: JSON.stringify(payload) });
      state.school = res.school || state.school;
      await renderHome();
      renderTeachers();
      fb.textContent = "Maktab ko'rsatkichlari muvaffaqiyatli saqlandi!";
      fb.className = "alert-box alert-success";
    } catch (err) { fb.textContent = err.message; fb.className = "alert-box alert-error"; }
  });

  document.getElementById("change-pw-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("pw-feedback");
    const btn = document.getElementById("save-admin-creds-btn");
    fb.className = "alert-box hidden";
    const cur = document.getElementById("cur-pw").value;
    const newUsername = document.getElementById("new-admin-username")?.value.trim() || "";
    const nw = document.getElementById("new-pw").value;
    const cnf = document.getElementById("confirm-pw").value;
    if (nw && nw !== cnf) {
      fb.textContent = "Yangi parol va tasdiqlash paroli bir xil emas.";
      fb.className = "alert-box alert-error";
      return;
    }
    if (btn) { btn.disabled = true; btn.textContent = "Saqlanmoqda..."; }
    try {
      const res = await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: cur, new_username: newUsername, new_password: nw }),
      });
      if (res.username && state.user) state.user.username = res.username;
      fb.textContent = res.message;
      fb.className = "alert-box alert-success";
      document.getElementById("cur-pw").value = "";
      document.getElementById("new-pw").value = "";
      document.getElementById("confirm-pw").value = "";
      loadSecurityAudit();
    } catch (err) {
      fb.textContent = err.message;
      fb.className = "alert-box alert-error";
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Admin login va parolini yangilash"; }
    }
  });

  document.getElementById("reset-other-pw-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("reset-pw-feedback");
    fb.className = "alert-box hidden";
    const username = document.getElementById("rp-username").value.trim();
    const new_password = document.getElementById("rp-new-pw").value;
    try {
      const res = await apiFetch("/api/admin/reset-password", { method: "POST", body: JSON.stringify({ username, new_password }) });
      fb.textContent = res.message;
      fb.className = "alert-box alert-success";
      document.getElementById("rp-new-pw").value = "";
      loadSecurityAudit();
    } catch (err) { fb.textContent = err.message; fb.className = "alert-box alert-error"; }
  });

  document.getElementById("create-user-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("user-create-feedback");
    fb.className = "alert-box hidden";
    const payload = {
      full_name: document.getElementById("nu-fullname").value.trim(),
      username: document.getElementById("nu-username").value.trim(),
      role: document.getElementById("nu-role").value,
      position: document.getElementById("nu-position").value.trim(),
      password: document.getElementById("nu-password").value,
    };
    try {
      await apiFetch("/api/admin/users", { method: "POST", body: JSON.stringify(payload) });
      fb.textContent = `"${payload.username}" hisobi xavfsiz yaratildi!`;
      fb.className = "alert-box alert-success";
      e.target.reset();
      loadSecurityAudit();
    } catch (err) { fb.textContent = err.message; fb.className = "alert-box alert-error"; }
  });

  document.getElementById("refresh-audit-btn")?.addEventListener("click", loadSecurityAudit);

  function renderAuditLogs() {
    const list = document.getElementById("audit-list");
    if (!list) return;
    if (!state.auditLogs.length) {
      list.innerHTML = `<div style="color:var(--text-soft);">Yozuvlar mavjud emas.</div>`;
      return;
    }
    list.innerHTML = state.auditLogs
      .map(
        (l) => `
      <div class="audit-row">
        <div>
          <span class="audit-badge sev-${esc(l.severity)}">${esc(l.event_type)}</span>
          <strong style="margin-left:8px;">${esc(l.username)}</strong>
          <span style="color:var(--text-muted);margin-left:6px;font-size:13.5px;">${esc(l.details)}</span>
        </div>
        <div style="font-size:12px;color:var(--text-soft);">${esc(l.ip_address)} • ${formatTimestamp(l.created_at)}</div>
      </div>`
      )
      .join("");
  }

  // ==================== 10. HARAKATLI FON, HOZIRGI ↔ YANGILANGAN ALIFBO, CHATGPT-AI VA IQ TEST ====================

  // ---- 10A. Jonli salomlashish + Stat animatsiyasi + Interaktiv zarralar kanvasi ----
  function updateLiveGreeting() {
    const el = document.getElementById("live-greeting-pill");
    if (!el) return;
    const now = new Date();
    const h = now.getHours();
    const greet = h >= 5 && h < 12 ? "Xayrli tong" : h >= 12 && h < 18 ? "Xayrli kun" : "Xayrli kech";
    const hh = String(h).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    const text = `${greet}! • ${hh}:${mm}`;
    el.textContent = currentScript === "reformed" ? toReformedUzbek(text) : text;
    if (el.firstChild) origTextMap.set(el.firstChild, text);
  }

  let statsAnimatedOnce = false;
  function animateStatCounter(el, targetVal) {
    if (!el) return;
    const num = parseInt(String(targetVal).replace(/\D/g, ""), 10);
    if (Number.isNaN(num) || num <= 0 || statsAnimatedOnce) {
      el.textContent = String(targetVal);
      return;
    }
    const startVal = num > 1500 ? num - 40 : 0;
    const duration = 750;
    const startTs = performance.now();
    function step(ts) {
      const p = Math.min(1, (ts - startTs) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(startVal + (num - startVal) * eased));
      if (p < 1) requestAnimationFrame(step);
      else el.textContent = String(targetVal);
    }
    requestAnimationFrame(step);
  }

  function initParticlesCanvas() {
    const canvas = document.getElementById("bg-particles");
    if (!canvas || !canvas.getContext) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const ctx = canvas.getContext("2d");
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);
    const colors = ["rgba(56,189,248,", "rgba(139,92,246,", "rgba(52,211,153,", "rgba(244,114,182,"];
    const count = Math.min(54, Math.max(24, Math.floor((w * h) / 28000)));
    const pts = Array.from({ length: count }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.55,
      vy: (Math.random() - 0.5) * 0.55,
      r: 1.5 + Math.random() * 2.1,
      c: colors[Math.floor(Math.random() * colors.length)],
    }));
    const mouse = { x: -9999, y: -9999 };
    window.addEventListener("mousemove", (e) => { mouse.x = e.clientX; mouse.y = e.clientY; }, { passive: true });
    window.addEventListener("mouseleave", () => { mouse.x = -9999; mouse.y = -9999; });
    window.addEventListener("resize", () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    });

    function draw() {
      if (document.hidden) {
        requestAnimationFrame(draw);
        return;
      }
      ctx.clearRect(0, 0, w, h);
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = p.c + "0.75)";
        ctx.fill();

        for (let j = i + 1; j < pts.length; j++) {
          const q = pts[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 135) {
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.strokeStyle = `rgba(129,140,248,${(1 - dist / 135) * 0.22})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
        const md = Math.hypot(p.x - mouse.x, p.y - mouse.y);
        if (md < 165) {
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = `rgba(56,189,248,${(1 - md / 165) * 0.36})`;
          ctx.lineWidth = 1.1;
          ctx.stroke();
        }
      }
      requestAnimationFrame(draw);
    }
    requestAnimationFrame(draw);
  }

  // ---- 10B. O'zbek alifbosi: Hozirgi (O', G', Sh, Ch) ↔ Yangilangan (Ō, Ḡ, Ş, Ç) ----
  const SCRIPT_STORAGE_KEY = "maktab49_script_v2";
  let currentScript = "current";
  const origTextMap = new WeakMap();
  const origAttrMap = new WeakMap();
  let isApplyingScript = false;
  let scriptRefreshTimer = null;

  const PROTECTED_TOKENS_RE = /(https?:\/\/\S+|@[A-Za-z0-9._-]+|\b(?:AI|IQ|ChatGPT|Instagram|GitHub|Google|Yandex|Maps|GPS|PBKDF2-SHA256|PBKDF2|SHA256|HttpOnly|CSRF|MP4|WEBM|JPG|PNG|WEBP|IELTS|Reels|Token|Cloud|IT|OFY|MFY|Admin|Present|Past|Future|Simple|Continuous|Python|HTML|CSS|JavaScript|Maktab49![A-Za-z0-9]+|ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b)/g;

  function toReformedSegment(seg) {
    if (!seg) return seg;
    let s = seg;
    // O' / o' -> Ō / ō, G' / g' -> Ḡ / ḡ
    s = s.replace(/O['ʻ’‘`´]/g, "Ō").replace(/o['ʻ’‘`´]/g, "ō");
    s = s.replace(/G['ʻ’‘`´]/g, "Ḡ").replace(/g['ʻ’‘`´]/g, "ḡ");
    // Sh / sh -> Ş / ş, Ch / ch -> Ç / ç
    s = s.replace(/SH/g, "Ş").replace(/Sh/g, "Ş").replace(/sh/g, "ş");
    s = s.replace(/CH/g, "Ç").replace(/Ch/g, "Ç").replace(/ch/g, "ç");
    return s;
  }

  function toReformedUzbek(text) {
    if (!text || typeof text !== "string") return text;
    return text.split(PROTECTED_TOKENS_RE).map((part, idx) => (idx % 2 === 1 ? part : toReformedSegment(part))).join("");
  }

  function normalizeReformedToCurrent(text) {
    return String(text || "")
      .replace(/Ō/g, "O'").replace(/ō/g, "o'")
      .replace(/Õ/g, "O'").replace(/õ/g, "o'")
      .replace(/Ḡ/g, "G'").replace(/ḡ/g, "g'")
      .replace(/Ş/g, "Sh").replace(/ş/g, "sh")
      .replace(/Ç/g, "Ch").replace(/ç/g, "ch");
  }

  function cyrillicToLatinForSearch(text) {
    const map = {
      А: "A", а: "a", Б: "B", б: "b", В: "V", в: "v", Г: "G", г: "g",
      Д: "D", д: "d", Е: "E", е: "e", Ё: "Yo", ё: "yo", Ж: "J", ж: "j",
      З: "Z", з: "z", И: "I", и: "i", Й: "Y", й: "y", К: "K", к: "k",
      Л: "L", л: "l", М: "M", м: "m", Н: "N", н: "n", О: "O", о: "o",
      П: "P", п: "p", Р: "R", р: "r", С: "S", с: "s", Т: "T", т: "t",
      У: "U", у: "u", Ф: "F", ф: "f", Х: "X", х: "x", Ц: "Ts", ц: "ts",
      Ч: "Ch", ч: "ch", Ш: "Sh", ш: "sh", Ъ: "'", ъ: "'", Ы: "I", ы: "i",
      Ь: "", ь: "", Э: "E", э: "e", Ю: "Yu", ю: "yu", Я: "Ya", я: "ya",
      Ў: "O'", ў: "o'", Қ: "Q", қ: "q", Ғ: "G'", ғ: "g'", Ҳ: "H", ҳ: "h",
    };
    let out = "";
    for (let i = 0; i < text.length; i++) out += map[text[i]] !== undefined ? map[text[i]] : text[i];
    return out;
  }

  function isSkippedNode(node) {
    const el = node.nodeType === 1 ? node : node.parentElement;
    if (!el) return true;
    return Boolean(el.closest("[data-no-translit], script, style, code, pre, svg"));
  }

  function applyScriptToSubtree(root, mode) {
    if (!root) return;
    isApplyingScript = true;
    try {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
      let node;
      while ((node = walker.nextNode())) {
        if (!node.nodeValue || !node.nodeValue.trim()) continue;
        if (isSkippedNode(node)) continue;
        if (!origTextMap.has(node)) origTextMap.set(node, node.nodeValue);
        const orig = origTextMap.get(node);
        const targetVal = mode === "reformed" ? toReformedUzbek(orig) : orig;
        if (node.nodeValue !== targetVal) node.nodeValue = targetVal;
      }

      if (root.querySelectorAll) {
        root.querySelectorAll("input[placeholder], textarea[placeholder], [title]").forEach((el) => {
          if (isSkippedNode(el)) return;
          if (el.tagName === "INPUT" && el.type === "password") return;
          let saved = origAttrMap.get(el);
          if (!saved) {
            saved = { placeholder: el.getAttribute("placeholder"), title: el.getAttribute("title") };
            origAttrMap.set(el, saved);
          }
          if (saved.placeholder) {
            const val = mode === "reformed" ? toReformedUzbek(saved.placeholder) : saved.placeholder;
            if (el.getAttribute("placeholder") !== val) el.setAttribute("placeholder", val);
          }
          if (saved.title) {
            const val = mode === "reformed" ? toReformedUzbek(saved.title) : saved.title;
            if (el.getAttribute("title") !== val) el.setAttribute("title", val);
          }
        });
      }
    } finally {
      isApplyingScript = false;
    }
  }

  function setScript(mode) {
    currentScript = mode === "reformed" ? "reformed" : "current";
    try { localStorage.setItem(SCRIPT_STORAGE_KEY, currentScript); } catch { /* ignore */ }
    document.querySelectorAll("[data-set-script]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.setScript === currentScript);
    });
    applyScriptToSubtree(document.body, currentScript);
    document.title = currentScript === "reformed"
      ? "Maktab 49 — Ta'lim Platformasi | Ellikqal'a, Soribiy OFY (Yangilangan alifbo)"
      : "Maktab 49 — Ta'lim Platformasi | Ellikqal'a, Soribiy OFY";
  }

  function scheduleScriptRefresh() {
    if (currentScript !== "reformed") return;
    clearTimeout(scriptRefreshTimer);
    scriptRefreshTimer = setTimeout(() => applyScriptToSubtree(document.body, "reformed"), 30);
  }

  document.querySelectorAll("[data-set-script]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setScript(btn.dataset.setScript);
      showToast(
        currentScript === "reformed"
          ? "Yangilangan alifboga (Ō, Ḡ, Ş, Ç) ōtkazildi ✓"
          : "Hozirgi alifboga (O', G', Sh, Ch) o'tkazildi ✓",
        "success"
      );
    });
  });

  const scriptObserver = new MutationObserver(() => {
    if (isApplyingScript || currentScript !== "reformed") return;
    scheduleScriptRefresh();
  });
  scriptObserver.observe(document.body, { childList: true, subtree: true });

  // ---- 10C. CHATGPT USLUBIDAGI AQLLI MAKTAB 49 AI YORDAMCHI ----
  const aiMessagesEl = document.getElementById("ai-chat-messages");
  const aiForm = document.getElementById("ai-chat-form");
  const aiInput = document.getElementById("ai-chat-input");
  let aiInitialized = false;

  function normalizeForSearch(str) {
    return cyrillicToLatinForSearch(normalizeReformedToCurrent(str))
      .toLowerCase()
      .replace(/[ʻ’‘`´']/g, "'")
      .replace(/[^a-z0-9'\s+\-*/^().,%?°]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  // Xavfsiz matematik ifoda hisoblagich (eval() siz — 100% xavfsiz!)
  function evalMathSafe(exprRaw) {
    const expr = exprRaw.replace(/×/g, "*").replace(/÷/g, "/").replace(/,/g, ".").replace(/\s+/g, "");
    const tokens = [];
    let i = 0;
    while (i < expr.length) {
      const ch = expr[i];
      if (/[0-9.]/.test(ch)) {
        let num = "";
        while (i < expr.length && /[0-9.]/.test(expr[i])) num += expr[i++];
        const val = parseFloat(num);
        if (Number.isNaN(val)) return null;
        tokens.push({ t: "n", v: val });
      } else if ("+-*/^()".includes(ch)) {
        tokens.push({ t: "op", v: ch });
        i++;
      } else {
        return null;
      }
    }
    if (!tokens.length) return null;
    let pos = 0;
    const peek = () => tokens[pos];
    const next = () => tokens[pos++];

    function parseExpr() {
      let left = parseTerm();
      while (peek() && peek().t === "op" && (peek().v === "+" || peek().v === "-")) {
        const op = next().v;
        const right = parseTerm();
        left = op === "+" ? left + right : left - right;
      }
      return left;
    }
    function parseTerm() {
      let left = parsePow();
      while (peek() && peek().t === "op" && (peek().v === "*" || peek().v === "/")) {
        const op = next().v;
        const right = parsePow();
        if (op === "/" && right === 0) throw new Error("ZERO_DIV");
        left = op === "*" ? left * right : left / right;
      }
      return left;
    }
    function parsePow() {
      let base = parseUnary();
      if (peek() && peek().t === "op" && peek().v === "^") {
        next();
        const exp = parsePow();
        base = Math.pow(base, exp);
      }
      return base;
    }
    function parseUnary() {
      if (peek() && peek().t === "op" && (peek().v === "+" || peek().v === "-")) {
        const op = next().v;
        return op === "-" ? -parseUnary() : parseUnary();
      }
      if (peek() && peek().t === "op" && peek().v === "(") {
        next();
        const val = parseExpr();
        if (!peek() || peek().v !== ")") return NaN;
        next();
        return val;
      }
      if (peek() && peek().t === "n") return next().v;
      return NaN;
    }

    const res = parseExpr();
    if (pos !== tokens.length || !Number.isFinite(res)) return null;
    return Math.round(res * 1e8) / 1e8;
  }

  function trySolveMath(raw) {
    const clean = String(raw || "").trim();
    // 1) Kvadrat ildiz: sqrt(144) yoki ildiz 144
    const sqMatch = clean.match(/(?:sqrt|ildiz|√)\s*\(?\s*(\d+(?:[.,]\d+)?)\s*\)?/i);
    if (sqMatch) {
      const n = parseFloat(sqMatch[1].replace(",", "."));
      if (n >= 0) {
        const r = Math.round(Math.sqrt(n) * 1e6) / 1e6;
        return `**Matematik hisoblash (Kvadrat ildiz):**\n\n\`√${n} = ${r}\`\n\nTekshirish: \`${r} × ${r} = ${Math.round(r * r * 1e6) / 1e6}\``;
      }
    }
    // 2) Foiz hisoblash: "400 ning 15%" yoki "15% of 400"
    const pctUz = clean.match(/(\d+(?:[.,]\d+)?)\s*(?:ning|dan)?\s*(\d+(?:[.,]\d+)?)\s*(?:%|foiz)/i);
    if (pctUz) {
      const base = parseFloat(pctUz[1].replace(",", "."));
      const pct = parseFloat(pctUz[2].replace(",", "."));
      const ans = Math.round(((base * pct) / 100) * 1e6) / 1e6;
      return `**Foiz hisoblash:**\n\n• Formula: \`(${base} × ${pct}) ÷ 100\`\n• Natija: **${ans}**\n\nDemak, ${base} sonining ${pct}% qismi **${ans}** ga teng.`;
    }
    // 3) Kvadrat tenglama: ax^2 + bx + c = 0
    const quad = clean.replace(/\s+/g, "").match(/^([+-]?\d*)x\^2([+-]\d+)x([+-]\d+)=0$/i);
    if (quad) {
      const a = quad[1] === "" || quad[1] === "+" ? 1 : quad[1] === "-" ? -1 : parseFloat(quad[1]);
      const b = parseFloat(quad[2]);
      const c = parseFloat(quad[3]);
      const D = b * b - 4 * a * c;
      if (D < 0) return `**Kvadrat tenglama yechimi:**\n\n\`${clean}\`\n• \`a = ${a}, b = ${b}, c = ${c}\`\n• Diskriminant: \`D = b² - 4ac = ${D}\`\n\n\`D < 0\` bo'lgani uchun haqiqiy ildizlari mavjud emas.`;
      const x1 = Math.round(((-b + Math.sqrt(D)) / (2 * a)) * 1e5) / 1e5;
      const x2 = Math.round(((-b - Math.sqrt(D)) / (2 * a)) * 1e5) / 1e5;
      return `**Kvadrat tenglama yechimi:**\n\n\`${clean}\`\n1. Koeffitsiyentlar: \`a = ${a}, b = ${b}, c = ${c}\`\n2. Diskriminant: \`D = (${b})² - 4·(${a})·(${c}) = ${D}\`\n3. Ildizlar:\n   • \`x₁ = ${x1}\`\n   • \`x₂ = ${x2}\``;
    }
    // 4) Oddiy arifmetik ifoda (masalan: "25 * 48 + 120 nechchi?")
    const exprMatch = clean.match(/(\(?-?\d+(?:[.,]\d+)?(?:\s*[+\-*/×÷^]\s*\(?-?\d+(?:[.,]\d+)?\)?)+)/);
    if (exprMatch && /[+\-*/×÷^]/.test(exprMatch[1])) {
      try {
        const val = evalMathSafe(exprMatch[1]);
        if (val !== null) {
          return `**Aniq hisob-kitob natijasi:**\n\n• Misol: \`${exprMatch[1].trim()}\`\n• Javob: **${val}**\n\nYana boshqa misol yoki tenglama yuborsangiz, darhol hisoblab beraman!`;
        }
      } catch (e) {
        if (e.message === "ZERO_DIV") return "Matematikada **0 ga bo'lish mumkin emas** (`n ÷ 0` aniqlanmagan).";
      }
    }
    return null;
  }

  function formatAiRichHtml(text) {
    let html = esc(text);
    html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
    return html;
  }

  function appendAiMessage(role, text, actions = [], animateStream = false) {
    if (!aiMessagesEl) return;
    const nowStr = new Date().toLocaleTimeString("uz-UZ", { hour: "2-digit", minute: "2-digit" });
    const wrap = document.createElement("div");
    wrap.className = `ai-msg ${role === "user" ? "is-user" : "is-bot"}`;
    const displayText = currentScript === "reformed" ? toReformedUzbek(text) : text;

    const actionsHtml = actions.length
      ? `<div class="ai-msg-actions">${actions
          .map((a) => {
            const label = currentScript === "reformed" ? toReformedUzbek(a.label) : a.label;
            if (a.href) return `<a class="ai-action-btn" href="${esc(a.href)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
            return `<button type="button" class="ai-action-btn" data-ai-goto="${esc(a.page || "home")}" ${a.tab ? `data-ai-tab="${esc(a.tab)}"` : ""}>${esc(label)}</button>`;
          })
          .join("")}</div>`
      : "";

    wrap.innerHTML = `
      <div class="ai-msg-avatar">${role === "user" ? "Siz" : "AI"}</div>
      <div class="ai-msg-bubble">
        <div class="ai-rich-text"></div>
        <div class="ai-actions-slot"></div>
        <div class="ai-msg-meta-bar">
          <div class="ai-msg-time">${nowStr}</div>
          ${role === "bot" ? `<button type="button" class="ai-copy-btn">Nusxalash</button>` : ""}
        </div>
      </div>`;

    const richEl = wrap.querySelector(".ai-rich-text");
    const actSlot = wrap.querySelector(".ai-actions-slot");
    const copyBtn = wrap.querySelector(".ai-copy-btn");

    copyBtn?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(displayText.replace(/\*\*/g, "").replace(/`/g, ""));
        copyBtn.textContent = "Nusxalandi ✓";
        setTimeout(() => (copyBtn.textContent = "Nusxalash"), 1600);
      } catch { /* ignore */ }
    });

    function mountActions() {
      if (!actionsHtml) return;
      actSlot.innerHTML = actionsHtml;
      actSlot.querySelectorAll("[data-ai-goto]").forEach((btn) => {
        btn.addEventListener("click", () => {
          switchPage(btn.dataset.aiGoto);
          if (btn.dataset.aiTab) switchNewsTab(btn.dataset.aiTab);
        });
      });
    }

    aiMessagesEl.appendChild(wrap);

    if (animateStream && role === "bot") {
      const words = displayText.split(/(\s+)/);
      let idx = 0;
      let built = "";
      function tick() {
        const chunk = words.slice(idx, idx + 3).join("");
        built += chunk;
        idx += 3;
        if (idx < words.length) {
          richEl.innerHTML = formatAiRichHtml(built) + `<span class="ai-stream-cursor"></span>`;
          aiMessagesEl.scrollTop = aiMessagesEl.scrollHeight;
          setTimeout(tick, 22);
        } else {
          richEl.innerHTML = formatAiRichHtml(displayText);
          mountActions();
          aiMessagesEl.scrollTop = aiMessagesEl.scrollHeight;
        }
      }
      tick();
    } else {
      richEl.innerHTML = formatAiRichHtml(displayText);
      mountActions();
      aiMessagesEl.scrollTop = aiMessagesEl.scrollHeight;
    }
  }

  function initAiWelcomeIfNeeded() {
    if (aiInitialized || !aiMessagesEl) return;
    aiInitialized = true;
    appendAiMessage(
      "bot",
      "Assalomu alaykum! Men **Maktab 49 AI Yordamchisi**man.\n\nMengа **ChatGPT** kabi istalgan savolingizni berishingiz mumkin:\n• **Sayt va 49-maktab:** to'garaklar, rahbariyat, 43 nafar ustoz, yangiliklar, Instagram, manzil va telefonlar\n• **Matematika misollari:** har qanday hisob-kitob, foiz, ildiz va kvadrat tenglamalarni yechib beraman (`25 * 48 + 120` yoki `x^2 - 5x + 6 = 0`)\n• **Maktab fanlari:** Algebra, Fizika, Ingliz tili, Informatika, Tarix, Biologiya, Kimyo\n• **IQ Test va o'qish bo'yicha maslahatlar**",
      [
        { label: "🧠 IQ Testni ishlash →", page: "iq" },
        { label: "To'garaklar →", page: "clubs" },
        { label: "Yangiliklar →", page: "news" },
      ],
      false
    );
  }

  function buildAiAnswer(rawQuestion) {
    const mathAns = trySolveMath(rawQuestion);
    if (mathAns) return { text: mathAns, actions: [{ label: "Algebra to'garagi →", page: "clubs" }] };

    const q = normalizeForSearch(rawQuestion);
    const s = state.school || {};
    const clubs = state.clubs || [];
    const teachers = state.teachers || [];
    const leadership = state.leadership || [];
    const announcements = state.announcements || [];
    const events = state.events || [];
    const achievements = state.achievements || [];
    const igUrl = s.instagram_url || "https://www.instagram.com/49_maktab_ellikqala?fqnt=aWg1MDdneXB4eHVw";
    const p1 = s.phone_1 || "+998 88 654 30 06";
    const p2 = s.phone_2 || "+998 77 312 84 85";

    // 1. IQ Test haqida
    if (/(iq|aykyu|intellekt|zakovat|test ishla)/.test(q)) {
      return {
        text: "**Maktab 49 Interaktiv IQ Testi:**\n\nYuqori menyuda **«IQ Test»** bo'limi mavjud! Unda:\n• **12 ta** mantiqiy, matematik va vizual-fazoviy savol\n• **10 daqiqalik** jonli taymer\n• Yakunda **80–145** oralig'ida shaxsiy IQ ballingiz, kuchli tomonlar tahlili va har bir savolning to'g'ri izohi ko'rsatiladi!",
        actions: [{ label: "🧠 IQ Testni boshlash →", page: "iq" }],
      };
    }

    // 2. Yangilangan / Hozirgi alifbo haqida
    if (/(alifbo|yangilangan|hozirgi alifbo|yozuv|harf|shrift)/.test(q)) {
      return {
        text: "**Alifbo almashtirish (Hozirgi ↔ Yangilangan):**\n\nYuqori o'ng burchakda **«Hozirgi | Yangilangan»** tugmasi bor:\n• **Hozirgi:** `O'`, `G'`, `Sh`, `Ch` (masalan: *O'qituvchilar, Bosh sahifa*)\n• **Yangilangan:** `Ō`, `Ḡ`, `Ş`, `Ç` (masalan: *Ōqituvçilar, Boş sahifa*)\n\nBir bosishda butun sayt matni tanlangan alifboga o'tadi va eslab qolinadi!",
        actions: [{ label: "Bosh sahifa →", page: "home" }],
      };
    }

    // 3. To'garaklar (Maktab 49)
    if (/(togarak|to'garak|krujok|qoshimcha|qo'shimcha|dars jadval|qachon o'til|qachon otil)/.test(q) || (/(algebra|ingliz|fizika)/.test(q) && /(qachon|kim|soat|kun|sinf|ustoz)/.test(q))) {
      const specific = clubs.filter((c) => q.includes(normalizeForSearch(c.subject).split(" ")[0]));
      const list = specific.length ? specific : clubs;
      const lines = list.map((c, i) => `**${i + 1}. ${c.subject} to'garagi**\n   • O'qituvchi: ${c.teacher_name}\n   • Kunlari: ${c.days}\n   • Vaqti: \`${c.time_range}\`\n   • Sinflar: ${c.grades}`);
      return {
        text: `**49-sonli maktab fan to'garaklari (${list.length} ta):**\n\n${lines.join("\n\n")}`,
        actions: [{ label: "To'garaklar bo'limi →", page: "clubs" }],
      };
    }

    // 4. Maktab fanlari: Algebra & Matematika bilimlari
    if (/(kvadrat tenglama|diskriminant|pifagor|geometriya|uchburchak|aylana|sinus|kosinus|logarifm|algebra formula)/.test(q)) {
      if (/pifagor/.test(q)) {
        return {
          text: "**Pifagor teoremasi:**\n\nTo'g'ri burchakli uchburchakda gipotenuza kvadrati katetlar kvadratlari yig'indisiga teng:\n• Formula: `a² + b² = c²`\n• Masalan: agar `a = 3`, `b = 4` bo'lsa, `c = √(9 + 16) = √25 = 5`.",
          actions: [{ label: "Algebra to'garagi →", page: "clubs" }],
        };
      }
      if (/aylana|doira/.test(q)) {
        return {
          text: "**Aylana va doira formulalari:**\n\n• Aylana uzunligi: `L = 2 · π · r` (`π ≈ 3.14`)\n• Doira yuzi: `S = π · r²`\n• Diametr: `d = 2 · r`",
          actions: [{ label: "Algebra to'garagi →", page: "clubs" }],
        };
      }
      return {
        text: "**Kvadrat tenglama va diskriminant formulasi:**\n\nUmumiy ko'rinishi: `ax² + bx + c = 0` (`a ≠ 0`)\n1. Diskriminant: `D = b² - 4ac`\n2. Agar `D > 0` bo'lsa, 2 ta ildiz: `x₁,₂ = (-b ± √D) / (2a)`\n3. Agar `D = 0` bo'lsa, 1 ta ildiz: `x = -b / (2a)`\n4. Agar `D < 0` bo'lsa, haqiqiy ildiz yo'q.\n\n*Maslahat:* Menga `x^2 - 5x + 6 = 0` kabi aniq tenglama yozsangiz, darhol yechib beraman!",
        actions: [{ label: "Algebra to'garagi →", page: "clubs" }],
      };
    }

    // 5. Fizika bilimlari
    if (/(nyuton|om qonun|fizika|tezlik|energiya|tortishish|kuch|tok kuchi|elektr)/.test(q)) {
      if (/om|elektr|tok/.test(q)) {
        return {
          text: "**Om qonuni (Zanjirning bir qismi uchun):**\n\n• Formula: `I = U / R`\n• `I` — tok kuchi (Amper, A)\n• `U` — kuchlanish (Volt, V)\n• `R` — qarshilik (Om, Ω)\n\nShuningdek: `U = I · R` va `R = U / I`.",
          actions: [{ label: "Fizika to'garagi →", page: "clubs" }],
        };
      }
      if (/tezlik|masofa|vaqt/.test(q)) {
        return {
          text: "**Tekis harakatda tezlik, masofa va vaqt:**\n\n• Masofa: `S = v · t`\n• Tezlik: `v = S / t`\n• Vaqt: `t = S / v`\n• Kinetik energiya: `Ek = (m · v²) / 2`",
          actions: [{ label: "Fizika to'garagi →", page: "clubs" }],
        };
      }
      return {
        text: "**Nyutonning 3 ta asosiy qonuni:**\n\n1. **1-qonun (Inersiya):** Jismga tashqi kuch ta'sir qilmasa, u tinch holatini yoki to'g'ri chiziqli tekis harakatini saqlaydi.\n2. **2-qonun:** Jismning tezlanishi unga ta'sir etuvchi kuchga to'g'ri, massasiga teskari proporsional: `F = m · a`.\n3. **3-qonun:** Har qanday ta'sirga teng va qarama-qarshi yo'nalgan aks ta'sir mavjud: `F₁ = -F₂`.",
        actions: [{ label: "Fizika to'garagi →", page: "clubs" }],
      };
    }

    // 6. Ingliz tili bilimlari
    if (/(ingliz|english|present|past|future|zamon|grammar|ielts|so'z|tarjima)/.test(q)) {
      return {
        text: "**Ingliz tilida eng muhim 3 ta zamon (Tenses):**\n\n1. **Present Simple** (doimiy harakat): `I / You / We / They + V1`, `He / She / It + V1 + s/es`\n   *Misol:* `She studies at School 49.`\n2. **Past Simple** (o'tgan zamon): `Subject + V2 (yoki V-ed)`\n   *Misol:* `We visited the library yesterday.`\n3. **Future Simple** (kelasi zamon): `Subject + will + V1`\n   *Misol:* `I will get a high IELTS score.`\n\nChuqurroq o'rganish uchun **Jumanazarova Dinara**ning Ingliz tili to'garagiga qatnashing (Seshanba, Payshanba, 15:00–17:00)!",
        actions: [{ label: "Ingliz tili to'garagi →", page: "clubs" }],
      };
    }

    // 7. Informatika & Dasturlash
    if (/(python|html|css|javascript|dastur|kod|algoritm|kompyuter|sun'iy intellekt|kiber)/.test(q)) {
      return {
        text: "**Informatika va Dasturlash asoslari:**\n\n• **HTML** — veb-sahifaning tuzilishi (skeleti)\n• **CSS** — sahifaning dizayni, ranglari va animatsiyasi\n• **JavaScript** — sahifani interaktiv va jonli qiluvchi til\n• **Python** — sun'iy intellekt, tahlil va backend dasturlash uchun eng qulay zamonaviy til\n\n*Misol (Python):* `print('Salom, Maktab 49!')`",
        actions: [{ label: "🧠 IQ Test →", page: "iq" }],
      };
    }

    // 8. Tarix / Geografiya / Biologiya / Kimyo
    if (/(ellikqal|qoraqalpog|o'zbekiston|amir temur|xorazmiy|ibn sino|fotosintez|kimyo|mendeleyev|suv formula|h2o|dnk)/.test(q)) {
      if (/fotosintez|biologiya|dnk/.test(q)) {
        return {
          text: "**Fotosintez jarayoni (Biologiya):**\n\nO'simliklar quyosh nuri ta'sirida karbonat angidrid (`CO₂`) va suv (`H₂O`) dan organik modda (glyukoza) hamda kislorod (`O₂`) hosil qiladi:\n`6CO₂ + 6H₂O + nur → C₆H₁₂O₆ + 6O₂`",
          actions: [],
        };
      }
      if (/kimyo|mendeleyev|suv|h2o/.test(q)) {
        return {
          text: "**Kimyodan asosiy ma'lumotlar:**\n\n• Suv formulasi: `H₂O` (2 ta vodorod, 1 ta kislorod)\n• Osh tuzi: `NaCl` (natriy xlorid)\n• Kislorod gazi: `O₂`, Karbonat angidrid: `CO₂`\n• D.I. Mendeleyev davriy jadvalida 118 ta kimyoviy element mavjud.",
          actions: [],
        };
      }
      return {
        text: "**O'zbekiston, Qoraqalpog'iston va Ellikqal'a haqida:**\n\n• **Ellikqal'a tumani** Qoraqalpog'iston Respublikasining janubi-sharqida joylashgan bo'lib, qadimgi **Ayoz qal'a**, **Tuproq qal'a** va **Guldursun qal'a** kabi tarixiy yodgorliklari bilan mashhur.\n• **49-sonli maktab** esa Soribiy OFY hududida **1988-yil 1-sentabrdan** beri yoshlarga ta'lim berib kelmoqda!",
        actions: [{ label: "Maktab lokatsiyasi →", page: "location" }],
      };
    }

    // 9. Soat va sana
    if (/(soat nech|bugun nech|qaysi kun|sana|vaqt nech)/.test(q)) {
      const now = new Date();
      const dtStr = now.toLocaleDateString("uz-UZ", { weekday: "long", year: "numeric", month: "long", day: "numeric" });
      const tmStr = now.toLocaleTimeString("uz-UZ", { hour: "2-digit", minute: "2-digit" });
      return {
        text: `**Hozirgi vaqt va sana:**\n\n• Sana: **${dtStr}**\n• Soat: \`${tmStr}\``,
        actions: [],
      };
    }

    // 10. Rahbariyat / Direktor / Admin
    if (/(direktor|rahbar|orinbosar|o'rinbosar|boshqar|admin|bekzod|elyor|muzaffar|gayrat|g'ayrat|ikram)/.test(q)) {
      const lines = leadership.map((l) => `• **${l.position}:** ${l.full_name}${l.phone ? ` (\`${l.phone}\`)` : ""}`);
      return {
        text: `**49-sonli maktab rahbariyati:**\n\n${lines.join("\n")}\n\n*Eslatma:* Oddiy foydalanuvchilarga login kerak emas — «Rahbariyat kirishi» faqat Direktor va Admin uchun.`,
        actions: [{ label: "Rahbariyat bo'limi →", page: "leadership" }],
      };
    }

    // 11. Instagram va videolar
    if (/(instagram|insta|reels|reel|video|lavha|tomosha)/.test(q)) {
      return {
        text: `**Rasmiy Instagram va videolar:**\n\nMaktabimiz sahifasi: **@49_maktab_ellikqala**\nSaytning **Yangiliklar → Instagram** va **Tadbirlar** bo'limlarida videolarni to'g'ridan-to'g'ri tomosha qilishingiz mumkin (${events.length} ta tadbir, ${(state.instagramPosts || []).length} ta Instagram videosi mavjud).`,
        actions: [
          { label: "Instagram videolari →", page: "news", tab: "instagram" },
          { label: "Tadbirlar →", page: "news", tab: "events" },
          { label: "@49_maktab_ellikqala ↗", href: igUrl },
        ],
      };
    }

    // 12. Yangiliklar, E'lonlar, Tadbirlar, Yutuqlar
    if (/(yangilik|elon|e'lon|tadbir|yutuq|galaba|g'alaba|olimpiada|xabar)/.test(q)) {
      const latestAnn = announcements[0] ? `\n**So'nggi e'lon:** «${announcements[0].title}» (${announcements[0].date})` : "";
      return {
        text: `**Yangiliklar bo'limi (4 ta qism):**\n\n1. **E'lonlar** (${announcements.length} ta)\n2. **Tadbirlar** — rasm va videolar (${events.length} ta)\n3. **Yutuqlar** — olimpiada va tanlovlar (${achievements.length} ta)\n4. **Instagram** — @49_maktab_ellikqala videolari${latestAnn}`,
        actions: [
          { label: "E'lonlar →", page: "news", tab: "announcements" },
          { label: "Tadbirlar →", page: "news", tab: "events" },
          { label: "Yutuqlar →", page: "news", tab: "achievements" },
        ],
      };
    }

    // 13. Manzil / Lokatsiya
    if (/(manzil|qayer|qayda|joylash|lokatsiya|xarita|map|gps|koordinat|soribiy|barhayot)/.test(q)) {
      const lat = s.location_lat || "41.572770";
      const lng = s.location_lng || "60.890981";
      return {
        text: `**49-sonli maktab manzili:**\n\n📍 ${s.location_detail || "Qoraqalpog'iston Respublikasi, Ellikqal'a tumani, Soribiy OFY (Barhayot MFY, Xabarchi ko'chasi, 305-uy)"}\n• GPS: \`${lat}, ${lng}\``,
        actions: [
          { label: "Lokatsiya xaritasi →", page: "location" },
          { label: "Google Maps ↗", href: `https://www.google.com/maps/search/?api=1&query=${lat},${lng}` },
        ],
      };
    }

    // 14. Telefon / Murojaat
    if (/(telefon|raqam|aloqa|murojaat|qongiroq|qo'ng'iroq|boglan|bog'lan|shikoyat)/.test(q)) {
      return {
        text: `**Rasmiy aloqa va murojaatlar:**\n\n📞 Telefon 1: \`${p1}\`\n📞 Telefon 2: \`${p2}\`\n👤 Administrator: **${s.admin_name || "Matsapayev Bekzod Dilshod o'g'li"}**\n\n«Murojaatlar» bo'limidan elektron xabar ham yuborishingiz mumkin.`,
        actions: [{ label: "Murojaat yuborish →", page: "contact" }],
      };
    }

    // 15. Aniq o'qituvchini qidirish (43 nafar ichidan)
    const stopWords = new Set(["maktab", "haqida", "ustoz", "oqituvchi", "o'qituvchi", "qachon", "qayerda", "kimlar", "nechta", "boladi", "bo'ladi", "saytni", "saytda", "qanday", "menga", "tushuntir", "bering", "nima"]);
    const tokens = q.split(" ").filter((w) => w.length >= 4 && !stopWords.has(w));
    if (tokens.length) {
      const matched = teachers.filter((t) => tokens.some((tok) => normalizeForSearch(t.full_name).includes(tok)));
      if (matched.length > 0 && matched.length <= 6) {
        const lines = matched.map((t) => `• **${t.full_name}** — ${t.subject} (${t.category})`);
        return {
          text: `**49-maktab o'qituvchilari ro'yxatidan topildi:**\n\n${lines.join("\n")}`,
          actions: [{ label: "Barcha 43 o'qituvchi →", page: "teachers" }],
        };
      }
    }

    // 16. Statistika / O'qituvchilar / O'quvchilar / Sinf xonalari
    if (/(oqituvchi|o'qituvchi|ustoz|pedagog|oquvchi|o'quvchi|nechta|soni|1988|sinf|kutubxona|rasm|galereya)/.test(q)) {
      return {
        text: `**49-sonli maktab ko'rsatkichlari:**\n\n• Tashkil etilgan: **${s.founded_date || "01/09/1988"}**\n• O'quvchilar: **${s.total_students || "473"} nafar** (1–11-sinflar)\n• O'qituvchilar: **${teachers.length} nafar**\n• Direktor o'rinbosarlari: **${s.deputy_directors || "2"} nafar**\n• Maktab fotolari: **${(state.gallery || []).length} ta** («Sinf xonalari» bo'limida)`,
        actions: [
          { label: "O'qituvchilar →", page: "teachers" },
          { label: "O'quvchilar →", page: "students" },
          { label: "Sinf xonalari →", page: "gallery" },
        ],
      };
    }

    // 17. Salomlashish / Rahmat / Yaxshi o'qish / Motivatsiya
    if (/^(salom|assalom|hello|hi|privet|привет|qalaysan|yaxshimisiz)/.test(q)) {
      return {
        text: "Va alaykum assalom! Men **Maktab 49 AI Yordamchisi**man. Sizga qanday yordam bera olaman?\n\nMaktab, to'garaklar, o'qituvchilar, matematika misollari, fizika/ingliz tili qoidalari yoki **IQ Test** haqida bemalol so'rashingiz mumkin!",
        actions: [
          { label: "🧠 IQ Test →", page: "iq" },
          { label: "To'garaklar →", page: "clubs" },
        ],
      };
    }
    if (/(rahmat|raxmat|tashakkur|spasibo|thank)/.test(q)) {
      return {
        text: "Arzimaydi! Har doim yordam berishga tayyorman. O'qish va ishlaringizda ulkan muvaffaqiyatlar tilayman!",
        actions: [{ label: "🧠 IQ Testni sinab ko'ring →", page: "iq" }],
      };
    }
    if (/(qanday yaxshi o'qi|imtihon|tayyorlan|maslahat|motivatsiya|vaqtni to'g'ri)/.test(q)) {
      return {
        text: "**Samarali o'qish va imtihonlarga tayyorlanish bo'yicha 5 ta oltin qoida:**\n\n1. **Pomodoro usuli:** 25 daqiqa to'liq diqqat bilan o'qing, 5 daqiqa dam oling.\n2. **Amaliyot:** Formulani yodlashdan ko'ra kamida 5 ta misol yechib mustahkamlang.\n3. **To'garaklar:** Maktabimizdagi Algebra, Ingliz tili va Fizika to'garaklariga muntazam qatnashing.\n4. **Takrorlash:** O'rgangan mavzuni ertasi kuni va 1 haftadan keyin qisqa takrorlang.\n5. **Uyqu va rejim:** 7–8 soat sifatli uyqu xotirani 2 barobar kuchaytiradi!",
        actions: [
          { label: "To'garaklar →", page: "clubs" },
          { label: "🧠 IQ Test →", page: "iq" },
        ],
      };
    }

    // 18. Sayt haqida / Umumiy yordam (har qanday savolga aniq va foydali javob)
    return {
      text: `Savolingizni qabul qildim: *«${rawQuestion.trim()}»*\n\nMen sizga quyidagi yo'nalishlarda aniq va tezkor yordam bera olaman:\n• **49-maktab portali:** Yangiliklar, To'garaklar (Algebra, Ingliz tili, Fizika), 43 nafar O'qituvchilar, Rahbariyat, Sinf xonalari, Lokatsiya va Murojaatlar (\`${p1}\`)\n• **Matematik misol yechish:** masalan \`(120 + 45) * 4\`, \`400 ning 15%\`, \`sqrt(225)\`, \`x^2 - 5x + 6 = 0\`\n• **Fanlardan tushuntirish:** Algebra, Fizika (Nyuton, Om), Ingliz tili zamonlari, Informatika, Biologiya, Kimyo\n• **Interaktiv IQ Test** va **Hozirgi / Yangilangan alifbo** qo'llanmasi\n\nAniqroq savol yozing — darhol batafsil javob beraman!`,
      actions: [
        { label: "🧠 IQ Test →", page: "iq" },
        { label: "Yangiliklar →", page: "news" },
        { label: "To'garaklar →", page: "clubs" },
        { label: "Murojaatlar →", page: "contact" },
      ],
    };
  }

  function handleAiQuestion(questionText) {
    const clean = String(questionText || "").trim();
    if (!clean) return;
    initAiWelcomeIfNeeded();
    appendAiMessage("user", clean, [], false);
    if (aiInput) aiInput.value = "";

    const typingEl = document.createElement("div");
    typingEl.className = "ai-msg is-bot";
    typingEl.innerHTML = `<div class="ai-msg-avatar">AI</div><div class="ai-msg-bubble"><div class="ai-typing-dots"><span></span><span></span><span></span></div></div>`;
    aiMessagesEl?.appendChild(typingEl);
    if (aiMessagesEl) aiMessagesEl.scrollTop = aiMessagesEl.scrollHeight;

    setTimeout(() => {
      typingEl.remove();
      const reply = buildAiAnswer(clean);
      appendAiMessage("bot", reply.text, reply.actions || [], true);
    }, 320);
  }

  aiForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    handleAiQuestion(aiInput?.value || "");
  });

  document.querySelectorAll("[data-ai-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => handleAiQuestion(btn.dataset.aiPrompt));
  });

  document.getElementById("ai-clear-btn")?.addEventListener("click", () => {
    if (aiMessagesEl) aiMessagesEl.innerHTML = "";
    aiInitialized = false;
    initAiWelcomeIfNeeded();
  });

  // ---- 10D. DINAMIK INTERAKTIV IQ TEST (HAR SAFAR YANGI VA O'ZGARUVCHAN SAVOLLAR!) ----
  const IQ_BEST_KEY = "maktab49_best_iq_v1";
  const IQ_SEEN_KEY = "maktab49_iq_seen_v1";

  function randInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
  }

  function shuffleArr(arr) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  function makeNumericOptions(correctVal, deltas) {
    const set = new Set([correctVal]);
    for (const d of shuffleArr(deltas)) {
      const cand = correctVal + d;
      if (cand > 0 && !set.has(cand)) set.add(cand);
      if (set.size === 4) break;
    }
    let step = 1;
    while (set.size < 4) {
      if (correctVal + step > 0) set.add(correctVal + step);
      step++;
    }
    const opts = shuffleArr(Array.from(set));
    return { options: opts.map(String), answer: opts.indexOf(correctVal) };
  }

  function shuffleQuestionOptions(item) {
    const indexed = item.options.map((text, idx) => ({ text, isCorrect: idx === item.answer }));
    const mixed = shuffleArr(indexed);
    return {
      ...item,
      options: mixed.map((x) => x.text),
      answer: mixed.findIndex((x) => x.isCorrect),
    };
  }

  // 5 ta har safar yangidan generatsiya qilinadigan dinamik IQ savollari
  function genNumberSequenceQ() {
    const kind = randInt(0, 3);
    if (kind === 0) {
      // Kvadratik o'sish (+d, +d+2, +d+4, ...)
      const start = randInt(1, 7);
      const d0 = randInt(2, 5);
      const seq = [start];
      for (let i = 0; i < 5; i++) seq.push(seq[seq.length - 1] + d0 + i * 2);
      const ans = seq.pop();
      const { options, answer } = makeNumericOptions(ans, [-4, -2, 2, 4, 6]);
      return {
        cat: "Matematika",
        q: `Ketma-ketlikdagi keyingi sonni toping:  ${seq.join(", ")}, ?`,
        options,
        answer,
        explain: `Farqlar har safar +2 ga ortib boradi (${d0}, ${d0 + 2}, ${d0 + 4}, ${d0 + 6}, ${d0 + 8}) → ${seq[seq.length - 1]} + ${d0 + 8} = ${ans}.`,
      };
    }
    if (kind === 1) {
      // 2x + k qonuniyati
      const a0 = randInt(2, 5);
      const k = randInt(-1, 3) || 1;
      const seq = [a0];
      for (let i = 0; i < 4; i++) seq.push(seq[seq.length - 1] * 2 + k);
      const ans = seq.pop();
      const { options, answer } = makeNumericOptions(ans, [-4, -2, 2, 4, 6, -6]);
      return {
        cat: "Matematika",
        q: `Qatorning keyingi sonini aniqlang:  ${seq.join(", ")}, ?`,
        options,
        answer,
        explain: `Har bir keyingi son oldingisini 2 ga ko'paytirib ${k > 0 ? `+${k} qo'shish` : `${k} ayirish`} orqali olinadi: ${seq[seq.length - 1]} × 2 ${k >= 0 ? `+ ${k}` : `- ${Math.abs(k)}`} = ${ans}.`,
      };
    }
    if (kind === 2) {
      // Maxsus Fibonachchi qatori
      const a = randInt(1, 4);
      const b = randInt(2, 6);
      const seq = [a, b];
      for (let i = 0; i < 5; i++) seq.push(seq[seq.length - 1] + seq[seq.length - 2]);
      const ans = seq.pop();
      const { options, answer } = makeNumericOptions(ans, [-3, -1, 2, 4, -2]);
      return {
        cat: "Matematika",
        q: `Ketma-ketlikni davom ettiring:  ${seq.join(", ")}, ?`,
        options,
        answer,
        explain: `Har bir son o'zidan oldingi ikkita sonning yig'indisiga teng: ${seq[seq.length - 2]} + ${seq[seq.length - 1]} = ${ans}.`,
      };
    }
    // Navbatlashuvchi (+a, ×2) qonuniyati
    const start = randInt(2, 6);
    const add = randInt(2, 5);
    const s0 = start;
    const s1 = s0 + add;
    const s2 = s1 * 2;
    const s3 = s2 + add;
    const s4 = s3 * 2;
    const ans = s4 + add;
    const { options, answer } = makeNumericOptions(ans, [-3, -2, 2, 4, add]);
    return {
      cat: "Matematika",
      q: `Qonuniyatni toping va keyingi sonni belgilang:  ${s0}, ${s1}, ${s2}, ${s3}, ${s4}, ?`,
      options,
      answer,
      explain: `Amallar navbatlashib keladi: +${add}, ×2, +${add}, ×2, +${add} → ${s4} + ${add} = ${ans}.`,
    };
  }

  function genArrowRotationSvgQ() {
    const dirs = [
      { label: "Yuqoriga (↑)", path: "M38 56V26M38 26L26 38M38 26L50 38" },
      { label: "O'ngga (→)", path: "M24 42H54M54 42L42 30M54 42L42 54" },
      { label: "Pastga (↓)", path: "M38 28V58M38 58L26 46M38 58L50 46" },
      { label: "Chapga (←)", path: "M52 42H22M22 42L34 30M22 42L34 54" },
    ];
    const startIdx = randInt(0, 3);
    const step = Math.random() < 0.5 ? 1 : 3; // 1 = soat strelkasi bo'ylab, 3 = qarshi
    const seqIdx = [0, 1, 2, 3].map((k) => (startIdx + k * step) % 4);
    const strokes = ["#38bdf8", "#a78bfa", "#34d399"];
    const boxes = [0, 1, 2]
      .map((i) => {
        const x = 4 + i * 92;
        return `<g transform="translate(${x},0)"><rect x="0" y="8" width="68" height="68" rx="14" fill="#13234a" stroke="${strokes[i]}" stroke-width="2"/><path d="${dirs[seqIdx[i]].path}" stroke="${strokes[i]}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></g>`;
      })
      .join("");
    const visual = `<svg width="360" height="84" viewBox="0 0 360 84" fill="none">${boxes}<rect x="280" y="8" width="68" height="68" rx="14" fill="#1e1b4b" stroke="#f59e0b" stroke-width="2.5" stroke-dasharray="6 4"/><text x="314" y="51" text-anchor="middle" fill="#fbbf24" font-size="28" font-weight="800">?</text></svg>`;
    const dirName = step === 1 ? "soat strelkasi bo'ylab 90°" : "soat strelkasiga qarshi 90°";
    return shuffleQuestionOptions({
      cat: "Fazoviy fikrlash",
      q: "Shakllar qonuniyatini aniqlang: 4-katakda strelka qaysi tomonga qaragan bo'ladi?",
      visual,
      options: dirs.map((d) => d.label),
      answer: seqIdx[3],
      explain: `Strelka har qadamda ${dirName} buriladi. Demak 4-katakda ${dirs[seqIdx[3]].label} bo'ladi.`,
    });
  }

  function genMatrixSvgQ() {
    const mode = randInt(0, 1); // 0: a+b=c, 1: a+b+k=c
    const k = mode === 0 ? 0 : randInt(1, 3);
    const rows = [0, 1, 2].map((r) => {
      const a = randInt(2, 7) + r * 2;
      const b = randInt(3, 9) + r * 2;
      return [a, b, a + b + k];
    });
    const ans = rows[2][2];
    const cells = rows
      .map((row, r) =>
        row
          .map((val, c) => {
            const x = 6 + c * 81;
            const y = 6 + r * 57;
            if (r === 2 && c === 2) {
              return `<rect x="${x}" y="${y}" width="72" height="48" rx="10" fill="#1e1b4b" stroke="#f59e0b" stroke-width="2.4" stroke-dasharray="6 4"/><text x="${x + 36}" y="${y + 31}" text-anchor="middle" fill="#fbbf24" font-size="22" font-weight="800">?</text>`;
            }
            const isRes = c === 2;
            return `<rect x="${x}" y="${y}" width="72" height="48" rx="10" fill="${isRes ? "#1b2d5b" : "#13234a"}" stroke="${isRes ? "#34d399" : "#38bdf8"}" stroke-width="1.8"/><text x="${x + 36}" y="${y + 31}" text-anchor="middle" fill="${isRes ? "#6ee7b7" : "#ffffff"}" font-size="20" font-weight="800">${val}</text>`;
          })
          .join("")
      )
      .join("");
    const visual = `<svg width="246" height="174" viewBox="0 0 246 174" fill="none">${cells}</svg>`;
    const { options, answer } = makeNumericOptions(ans, [-3, -1, 1, 2, 4]);
    return {
      cat: "Fazoviy fikrlash",
      q: "Sonlar jadvalidagi qonuniyatni toping: so'roq (?) o'rnida qaysi son bo'lishi kerak?",
      visual,
      options,
      answer,
      explain: k === 0
        ? `Har bir qatorda 1-son + 2-son = 3-son: ${rows[2][0]} + ${rows[2][1]} = ${ans}.`
        : `Har bir qatorda 1-son + 2-son + ${k} = 3-son: ${rows[2][0]} + ${rows[2][1]} + ${k} = ${ans}.`,
    };
  }

  function genDotsSvgQ() {
    const isDouble = Math.random() < 0.5;
    const counts = isDouble ? [1, 2, 4, 8] : (() => {
      const s = randInt(1, 3);
      const d = randInt(2, 3);
      return [s, s + d, s + 2 * d, s + 3 * d];
    })();
    const ans = counts[3];
    const strokes = ["#38bdf8", "#a78bfa", "#34d399"];
    const renderDots = (cx, n, color) => {
      const coords = [];
      if (n === 1) coords.push([0, 0]);
      else {
        const rad = n <= 3 ? 12 : 15;
        for (let i = 0; i < n; i++) {
          const ang = (Math.PI * 2 * i) / n - Math.PI / 2;
          coords.push([Math.cos(ang) * rad, Math.sin(ang) * rad]);
        }
      }
      return coords.map(([dx, dy]) => `<circle cx="${(cx + dx).toFixed(1)}" cy="${(42 + dy).toFixed(1)}" r="4.5" fill="${color}"/>`).join("");
    };
    const circles = [0, 1, 2]
      .map((i) => {
        const cx = 40 + i * 92;
        return `<circle cx="${cx}" cy="42" r="32" fill="#13234a" stroke="${strokes[i]}" stroke-width="2"/>${renderDots(cx, counts[i], strokes[i])}`;
      })
      .join("");
    const visual = `<svg width="360" height="84" viewBox="0 0 360 84" fill="none">${circles}<circle cx="316" cy="42" r="32" fill="#1e1b4b" stroke="#f59e0b" stroke-width="2.5" stroke-dasharray="6 4"/><text x="316" y="51" text-anchor="middle" fill="#fbbf24" font-size="28" font-weight="800">?</text></svg>`;
    const { options, answer } = makeNumericOptions(ans, [-2, -1, 1, 2, 3]);
    return {
      cat: "Fazoviy fikrlash",
      q: "Doiralar ichidagi nuqtalar soni qonuniyatini toping: 4-doirada nechta nuqta bo'ladi?",
      visual,
      options: options.map((o) => `${o} ta nuqta`),
      answer,
      explain: isDouble
        ? `Har bir doirada nuqtalar soni 2 barobar ortadi: 1 → 2 → 4 → 8 ta nuqta.`
        : `Har bir doirada nuqtalar soni +${counts[1] - counts[0]} ga ortadi: ${counts[0]} → ${counts[1]} → ${counts[2]} → ${ans} ta nuqta.`,
    };
  }

  function genCipherQ() {
    const words = ["KOD", "BIL", "ILM", "FAN", "NUR", "TONG", "YURT", "OLIM", "ZAFAR", "MAKTAB"];
    const word = words[randInt(0, words.length - 1)];
    const shift = randInt(1, 3);
    const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const enc = (w, sh) =>
      w
        .split("")
        .map((ch) => alpha[(alpha.indexOf(ch) + sh) % 26])
        .join("");
    const correct = enc(word, shift);
    const d1 = enc(word, shift + 1);
    const d2 = enc(word, shift === 1 ? 3 : shift - 1);
    const d3 = correct.slice(0, -1) + alpha[(alpha.indexOf(correct[correct.length - 1]) + 1) % 26];
    const ex1 = `A → ${alpha[shift]}`;
    const ex2 = `B → ${alpha[1 + shift]}`;
    return shuffleQuestionOptions({
      cat: "Tahlil",
      q: `Shifrlash qoidasiga ko'ra ${ex1}, ${ex2} bo'lsa, «${word}» so'zi qanday yoziladi?`,
      options: [correct, d1, d2, d3],
      answer: 0,
      explain: `Har bir harf lotin alifbosida +${shift} ta oldinga siljiydi: ${word} → ${correct}.`,
    });
  }

  // 24 ta saralangan o'zbekcha mantiq, tahlil va matematika IQ savollari banki
  const IQ_STATIC_BANK = [
    {
      id: "b1", cat: "Mantiq",
      q: "5 ta dastgoh 5 daqiqada 5 ta detal tayyorlaydi. 100 ta dastgoh 100 ta detalni necha daqiqada tayyorlaydi?",
      options: ["1 daqiqada", "5 daqiqada", "20 daqiqada", "100 daqiqada"],
      answer: 1,
      explain: "1 ta dastgoh 1 ta detalni 5 daqiqada tayyorlaydi. 100 ta dastgoh bir vaqtda ishlaganda ham 5 daqiqa ketadi.",
    },
    {
      id: "b2", cat: "Tahlil",
      q: "Mantiqiy juftlikni to'ldiring:   Kitob : Kutubxona  ::  Rasm : ?",
      options: ["Qalam", "Galereya", "Bo'yoq", "Ramka"],
      answer: 1,
      explain: "Kitoblar saqlanadigan joy — Kutubxona; rasmlar namoyish qilinadigan joy — Galereya.",
    },
    {
      id: "b3", cat: "Mantiq",
      q: "Akasi 16 yoshda, singlisi esa undan 4 barobar kichik. Akasi singlisidan 2 barobar katta bo'lganda, akasi necha yoshda bo'ladi?",
      options: ["20 yoshda", "22 yoshda", "24 yoshda", "28 yoshda"],
      answer: 2,
      explain: "Singlisi 4 yoshda, yosh farqi 12 yil. Akasi 2 barobar katta bo'lganda singlisi 12, akasi 24 yoshda bo'ladi.",
    },
    {
      id: "b4", cat: "Mantiq",
      q: "Barcha atirgullar guldir. Ba'zi gullar tez so'liydi. Qaysi xulosa ANIQ to'g'ri?",
      options: ["Barcha atirgullar tez so'liydi", "Hech bir atirgul tez so'limaydi", "Ba'zi atirgullar tez so'lishi mumkin", "Barcha gullar atirguldir"],
      answer: 2,
      explain: "«Ba'zi gullar» deyilgani uchun atirgullarning hammasi emas, balki ba'zilari tez so'lishi mumkin.",
    },
    {
      id: "b5", cat: "Tahlil",
      q: "Qaysi so'z mantiqan qolgan uchitasiga mos kelmaydi (ortiqcha)?",
      options: ["Uchburchak", "Kvadrat", "Doira", "Kub"],
      answer: 3,
      explain: "Uchburchak, kvadrat va doira — tekis (2D) shakllar; Kub esa fazoviy (3D) jismdir.",
    },
    {
      id: "b6", cat: "Matematika",
      q: "Soat 3:15 bo'lganda soat va minut millari orasidagi burchak necha gradus bo'ladi?",
      options: ["0°", "7.5°", "15°", "22.5°"],
      answer: 1,
      explain: "Minut mili 3 da (90°), soat mili esa 15 daqiqada 3 dan 7.5° oldinga siljiydi (97.5°). Farq: 7.5°.",
    },
    {
      id: "b7", cat: "Mantiq",
      q: "Yugurish musobaqasida siz 2-o'rindagi sportchini quvib o'tdingiz. Hozir nechanchi o'rindasiz?",
      options: ["1-o'rinda", "2-o'rinda", "3-o'rinda", "4-o'rinda"],
      answer: 1,
      explain: "2-o'rindagi sportchini quvib o'tsangiz, uning o'rnini egallaysiz — ya'ni 2-o'rinda bo'lasiz!",
    },
    {
      id: "b8", cat: "Mantiq",
      q: "Ko'lda nilufar bargi har kuni 2 barobar kattalashadi. 48 kunda butun ko'lni qoplasa, ko'lning yarmi necha kunda qoplangan?",
      options: ["24 kunda", "36 kunda", "46 kunda", "47 kunda"],
      answer: 3,
      explain: "Har kuni 2 barobar ko'paygani uchun 48-kundan 1 kun oldin — 47-kunda ko'lning roppa-rosa yarmi qoplangan.",
    },
    {
      id: "b9", cat: "Tahlil",
      q: "Mantiqiy bog'liqlikni toping:   Termometr : Harorat  ::  Spidometr : ?",
      options: ["Masofa", "Tezlik", "Vaqt", "Og'irlik"],
      answer: 1,
      explain: "Termometr haroratni, spidometr esa harakat tezligini o'lchaydi.",
    },
    {
      id: "b10", cat: "Matematika",
      q: "Daftar va ruchka birgalikda 11 000 so'm turadi. Daftar ruchkadan 10 000 so'm qimmat. Ruchka necha so'm?",
      options: ["1 000 so'm", "500 so'm", "1 500 so'm", "2 000 so'm"],
      answer: 1,
      explain: "Ruchka x bo'lsa, daftar x + 10 000. 2x + 10 000 = 11 000 → 2x = 1 000 → x = 500 so'm.",
    },
    {
      id: "b11", cat: "Mantiq",
      q: "Sardor Alidan baland, lekin Bekzoddan past. Aziz esa Alidan past. Eng baland kim?",
      options: ["Sardor", "Ali", "Bekzod", "Aziz"],
      answer: 2,
      explain: "Tartib: Bekzod > Sardor > Ali > Aziz. Demak eng balandi — Bekzod.",
    },
    {
      id: "b12", cat: "Tahlil",
      q: "Qaysi biri qolganlaridan mantiqan farq qiladi?",
      options: ["Toshkent", "Nukus", "Samarqand", "Amudaryo"],
      answer: 3,
      explain: "Toshkent, Nukus va Samarqand — shaharlar; Amudaryo esa daryo nomidir.",
    },
    {
      id: "b13", cat: "Matematika",
      q: "3 ta mushuk 3 daqiqada 3 ta sichqon tutsa, 1 ta mushuk 100 ta sichqonni necha daqiqada tutadi?",
      options: ["100 daqiqada", "300 daqiqada", "33 daqiqada", "90 daqiqada"],
      answer: 1,
      explain: "1 ta mushuk 1 ta sichqonni 3 daqiqada tutadi, demak 100 ta sichqon uchun 100 × 3 = 300 daqiqa kerak.",
    },
    {
      id: "b14", cat: "Mantiq",
      q: "Agar ertadan keyingi kun Payshanba bo'lsa, kecha haftaning qaysi kuni edi?",
      options: ["Yakshanba", "Dushanba", "Seshanba", "Chorshanba"],
      answer: 1,
      explain: "Ertadan keyin Payshanba → ertaga Chorshanba → bugun Seshanba → kecha Dushanba edi.",
    },
    {
      id: "b15", cat: "Tahlil",
      q: "Juftlikni to'ldiring:   Shifokor : Stetoskop  ::  Astronom : ?",
      options: ["Mikroskop", "Teleskop", "Kompas", "Barometr"],
      answer: 1,
      explain: "Shifokorning asosiy asbobi stetoskop bo'lsa, astronomniki osmon jismlarini kuzatuvchi teleskopdir.",
    },
    {
      id: "b16", cat: "Matematika",
      q: "1 dan 100 gacha bo'lgan barcha natural sonlar yig'indisi nechaga teng?",
      options: ["4950", "5000", "5050", "5100"],
      answer: 2,
      explain: "Gauss formulasi: n·(n+1)/2 = 100 × 101 / 2 = 5050.",
    },
    {
      id: "b17", cat: "Mantiq",
      q: "Bir yilda nechta oyda kamida 28 kun bor?",
      options: ["1 ta oyda", "4 ta oyda", "11 ta oyda", "Barcha 12 oyda"],
      answer: 3,
      explain: "Har bir oyda (hatto fevralda ham!) kamida 28 kun mavjud — demak barcha 12 oyda!",
    },
    {
      id: "b18", cat: "Tahlil",
      q: "Qaysi sayyora ro'yxatda ortiqcha (mantiqan mos emas)?",
      options: ["Yer", "Mars", "Oy", "Yupiter"],
      answer: 2,
      explain: "Yer, Mars va Yupiter — sayyoralar; Oy esa Yerning tabiiy yo'ldoshidir.",
    },
    {
      id: "b19", cat: "Matematika",
      q: "To'g'ri to'rtburchakning bo'yi 2 barobar, eni ham 2 barobar oshirilsa, uning yuzi necha barobar ortadi?",
      options: ["2 barobar", "3 barobar", "4 barobar", "6 barobar"],
      answer: 2,
      explain: "Yuz = bo'y × eni. (2a) × (2b) = 4ab, ya'ni yuz 4 barobar ortadi.",
    },
    {
      id: "b20", cat: "Mantiq",
      q: "Ota 36 yoshda, o'g'li 6 yoshda. Necha yildan keyin ota o'g'lidan roppa-rosa 4 barobar katta bo'ladi?",
      options: ["2 yildan keyin", "4 yildan keyin", "6 yildan keyin", "8 yildan keyin"],
      answer: 1,
      explain: "36 + x = 4(6 + x) → 36 + x = 24 + 4x → 3x = 12 → x = 4 yildan keyin (ota 40, o'g'il 10).",
    },
    {
      id: "b21", cat: "Tahlil",
      q: "Mantiqiy bog'liqlik:   Urug' : Daraxt  ::  Tuxum : ?",
      options: ["Uy", "Qush", "Barg", "Suv"],
      answer: 1,
      explain: "Urug'dan daraxt o'sib chiqqanidek, tuxumdan qush paydo bo'ladi.",
    },
    {
      id: "b22", cat: "Matematika",
      q: "Sinfda 30 ta o'quvchi bor. 20 tasi futbol, 15 tasi shaxmat o'ynaydi. Har bir o'quvchi kamida bitta o'yin o'ynasa, ikkalasini ham o'ynaydiganlar nechta?",
      options: ["3 ta", "5 ta", "10 ta", "15 ta"],
      answer: 1,
      explain: "20 + 15 - 30 = 5 nafar o'quvchi ham futbol, ham shaxmat o'ynaydi.",
    },
    {
      id: "b23", cat: "Mantiq",
      q: "Qorong'i xonada 1 ta gugurt cho'pingiz bor. Xonada sham, kerosin lampa va pechka turibdi. Avval nimani yoqasiz?",
      options: ["Shamni", "Kerosin lampani", "Pechkani", "Gugurt cho'pini"],
      answer: 3,
      explain: "Boshqa narsalarni yoqishdan oldin albatta gugurt cho'pining o'zini yoqishingiz kerak!",
    },
    {
      id: "b24", cat: "Tahlil",
      q: "Qaysi fan aniq fanlar guruhiga kirmaydi?",
      options: ["Algebra", "Geometriya", "Fizika", "Adabiyot"],
      answer: 3,
      explain: "Algebra, geometriya va fizika aniq/tabiiy fanlar; Adabiyot esa gumanitar fandir.",
    },
  ];

  function buildDynamicIqSession() {
    // 1) Oldingi urinishda tushgan bank savollarini takrorlamaslik
    let seen = [];
    try { seen = JSON.parse(sessionStorage.getItem(IQ_SEEN_KEY) || "[]"); } catch { seen = []; }
    let freshPool = IQ_STATIC_BANK.filter((item) => !seen.includes(item.id));
    if (freshPool.length < 7) {
      seen = [];
      freshPool = IQ_STATIC_BANK.slice();
    }
    const pickedStatic = shuffleArr(freshPool).slice(0, 7).map(shuffleQuestionOptions);
    const nextSeen = [...seen, ...pickedStatic.map((x) => x.id)];
    try { sessionStorage.setItem(IQ_SEEN_KEY, JSON.stringify(nextSeen)); } catch { /* ignore */ }

    // 2) 5 ta har safar yangidan generatsiya qilingan dinamik savol
    const generated = [
      genNumberSequenceQ(),
      genArrowRotationSvgQ(),
      genMatrixSvgQ(),
      genDotsSvgQ(),
      genCipherQ(),
    ];

    // 3) Hammasini aralashtirib 12 ta noyob savol qaytarish
    return shuffleArr([...pickedStatic, ...generated]);
  }

  const iqState = {
    running: false,
    userName: "",
    questions: [],
    index: 0,
    answers: [],
    secondsLeft: 600,
    startTimeMs: 0,
    timerId: null,
    lastResultText: "",
  };

  function renderIqBestBanner() {
    const el = document.getElementById("iq-best-banner");
    if (!el) return;
    try {
      const best = JSON.parse(localStorage.getItem(IQ_BEST_KEY) || "null");
      if (best && best.iq) {
        el.textContent = `🏆 Sizning eng yaxshi natijangiz: ${best.iq} IQ (${best.correct}/12 to'g'ri)`;
        el.classList.remove("hidden");
      } else {
        el.classList.add("hidden");
      }
    } catch { el.classList.add("hidden"); }
  }

  function updateIqTimerDisplay() {
    const tEl = document.getElementById("iq-timer-text");
    const pill = document.getElementById("iq-timer-pill");
    const mm = String(Math.floor(iqState.secondsLeft / 60)).padStart(2, "0");
    const ss = String(iqState.secondsLeft % 60).padStart(2, "0");
    if (tEl) tEl.textContent = `${mm}:${ss}`;
    if (pill) pill.classList.toggle("is-low", iqState.secondsLeft <= 60);
  }

  function renderIqQuestion() {
    const item = iqState.questions[iqState.index];
    if (!item) return;
    const total = iqState.questions.length;
    document.getElementById("iq-q-counter").textContent = `Savol ${iqState.index + 1} / ${total}`;
    document.getElementById("iq-q-category").textContent = item.cat;
    document.getElementById("iq-progress-fill").style.width = `${Math.round(((iqState.index + 1) / total) * 100)}%`;

    const vis = document.getElementById("iq-q-visual");
    if (item.visual) {
      vis.innerHTML = item.visual;
      vis.classList.remove("hidden");
    } else {
      vis.innerHTML = "";
      vis.classList.add("hidden");
    }

    document.getElementById("iq-q-text").textContent = item.q;
    const optsEl = document.getElementById("iq-options");
    const letters = ["A", "B", "C", "D"];
    optsEl.innerHTML = item.options
      .map((opt, idx) => {
        const selected = iqState.answers[iqState.index] === idx ? "selected" : "";
        return `<button type="button" class="iq-option-btn ${selected}" data-iq-opt="${idx}"><span class="iq-opt-letter">${letters[idx]}</span><span>${esc(opt)}</span></button>`;
      })
      .join("");

    optsEl.querySelectorAll("[data-iq-opt]").forEach((btn) => {
      btn.addEventListener("click", () => {
        iqState.answers[iqState.index] = Number(btn.dataset.iqOpt);
        renderIqQuestion();
      });
    });

    const prevBtn = document.getElementById("iq-prev-btn");
    const nextBtn = document.getElementById("iq-next-btn");
    const finBtn = document.getElementById("iq-finish-btn");
    if (prevBtn) prevBtn.disabled = iqState.index === 0;
    const isLast = iqState.index === total - 1;
    nextBtn?.classList.toggle("hidden", isLast);
    finBtn?.classList.toggle("hidden", !isLast);
    if (currentScript === "reformed") scheduleScriptRefresh();
  }

  function launchIqConfetti() {
    const host = document.getElementById("iq-confetti");
    if (!host) return;
    host.innerHTML = "";
    const palette = ["#38bdf8", "#8b5cf6", "#10b981", "#f59e0b", "#ec4899"];
    for (let i = 0; i < 36; i++) {
      const piece = document.createElement("i");
      piece.style.left = `${Math.random() * 100}%`;
      piece.style.background = palette[i % palette.length];
      piece.style.animationDelay = `${Math.random() * 0.6}s`;
      piece.style.animationDuration = `${1.8 + Math.random() * 1.1}s`;
      host.appendChild(piece);
    }
    setTimeout(() => { host.innerHTML = ""; }, 3500);
  }

  function finishIqTest() {
    if (iqState.timerId) {
      clearInterval(iqState.timerId);
      iqState.timerId = null;
    }
    iqState.running = false;
    const qs = iqState.questions;
    const total = qs.length || 12;

    const elapsedSec = Math.max(1, Math.round((Date.now() - iqState.startTimeMs) / 1000));
    let correctCount = 0;
    const catTotals = {};
    const catCorrect = {};
    qs.forEach((q, idx) => {
      catTotals[q.cat] = (catTotals[q.cat] || 0) + 1;
      catCorrect[q.cat] = catCorrect[q.cat] || 0;
      if (iqState.answers[idx] === q.answer) {
        correctCount++;
        catCorrect[q.cat]++;
      }
    });

    const baseIq = 80 + Math.round((correctCount / total) * 58);
    const speedBonus = correctCount >= 8 && elapsedSec <= 300 ? 7 : correctCount >= 6 && elapsedSec <= 420 ? 4 : 0;
    const iqScore = Math.min(145, baseIq + speedBonus);

    let levelTitle = "O'rtacha daraja";
    let levelDesc = "Yaxshi boshlanish! Mantiqiy mashqlar va fan to'garaklari bilan natijangizni tezda 120+ ga ko'tarishingiz mumkin.";
    if (iqScore >= 130) {
      levelTitle = "🌟 Daho / Juda yuqori intellekt";
      levelDesc = "Ajoyib natija! Sizda kuchli analitik fikrlash, tez mantiqiy xulosa chiqarish va murakkab qonuniyatlarni ko'rish qobiliyati bor!";
    } else if (iqScore >= 115) {
      levelTitle = "🚀 Yuqori intellekt darajasi";
      levelDesc = "Zo'r natija! Siz mantiqiy va matematik masalalarni o'rtachadan ancha yuqori darajada hal qilasiz.";
    } else if (iqScore >= 100) {
      levelTitle = "✅ Yaxshi / O'rtachadan yuqori";
      levelDesc = "Barakalla! Mustahkam mantiqiy fikrlashingiz bor. Yana biroz mashq qilsangiz, eng yuqori pog'onaga chiqasiz.";
    }

    try {
      const prev = JSON.parse(localStorage.getItem(IQ_BEST_KEY) || "null");
      if (!prev || iqScore > prev.iq) {
        localStorage.setItem(IQ_BEST_KEY, JSON.stringify({ iq: iqScore, correct: correctCount, date: new Date().toISOString().slice(0, 10) }));
      }
    } catch { /* ignore */ }

    document.getElementById("iq-quiz-screen").classList.add("hidden");
    document.getElementById("iq-result-screen").classList.remove("hidden");

    const userTag = document.getElementById("iq-result-user-tag");
    userTag.textContent = iqState.userName ? `${iqState.userName} — Shaxsiy IQ Natijasi` : "Sizning Shaxsiy IQ Natijangiz";
    document.getElementById("iq-level-badge").textContent = levelTitle;
    document.getElementById("iq-level-desc").textContent = levelDesc;

    const mm = String(Math.floor(elapsedSec / 60)).padStart(2, "0");
    const ss = String(elapsedSec % 60).padStart(2, "0");
    document.getElementById("iq-summary-stats").innerHTML = `
      <div class="iq-meta-box"><strong>${correctCount} / ${total}</strong><span>To'g'ri javoblar</span></div>
      <div class="iq-meta-box"><strong>${Math.round((correctCount / total) * 100)}%</strong><span>Aniqlik darajasi</span></div>
      <div class="iq-meta-box"><strong>${mm}:${ss}</strong><span>Sarflangan vaqt</span></div>`;

    document.getElementById("iq-breakdown").innerHTML = Object.keys(catTotals)
      .map((cat) => {
        const pct = Math.round((catCorrect[cat] / catTotals[cat]) * 100);
        return `
        <div class="iq-cat-bar-box">
          <div class="iq-cat-bar-head"><span>${esc(cat)}</span><span>${catCorrect[cat]}/${catTotals[cat]} (${pct}%)</span></div>
          <div class="progress-track"><div class="progress-fill fill-blue" style="width:${pct}%"></div></div>
        </div>`;
      })
      .join("");

    const revEl = document.getElementById("iq-review-list");
    revEl.classList.add("hidden");
    const revBtn = document.getElementById("iq-toggle-review-btn");
    if (revBtn) revBtn.textContent = "Javoblar tahlilini ko'rish";
    revEl.innerHTML = qs
      .map((q, idx) => {
        const userAns = iqState.answers[idx];
        const ok = userAns === q.answer;
        const userLabel = userAns !== undefined ? q.options[userAns] : "Belgilangan emas";
        return `
        <div class="iq-review-item ${ok ? "" : "is-wrong"}">
          <strong>${idx + 1}. ${esc(q.q)}</strong>
          <div class="iq-review-meta">
            Sizning javobingiz: <span style="color:${ok ? "#34d399" : "#fb7185"};font-weight:700;">${esc(userLabel)} ${ok ? "✓" : "✗"}</span>
            ${!ok ? ` • To'g'ri javob: <span style="color:#34d399;font-weight:700;">${esc(q.options[q.answer])}</span>` : ""}<br/>
            Izoh: ${esc(q.explain)}
          </div>
        </div>`;
      })
      .join("");

    const circle = document.getElementById("iq-gauge-progress");
    const scoreEl = document.getElementById("iq-score-num");
    const circum = 477.5;
    const ratio = Math.max(0.12, Math.min(1, (iqScore - 70) / 80));
    if (circle) {
      circle.style.strokeDashoffset = String(circum);
      setTimeout(() => { circle.style.strokeDashoffset = String(circum * (1 - ratio)); }, 80);
    }
    let curVal = 70;
    const stepTimer = setInterval(() => {
      curVal += Math.ceil((iqScore - curVal) / 6);
      if (curVal >= iqScore) {
        curVal = iqScore;
        clearInterval(stepTimer);
      }
      if (scoreEl) scoreEl.textContent = String(curVal);
    }, 30);

    iqState.lastResultText = `Maktab 49 IQ Testi natijam${iqState.userName ? ` (${iqState.userName})` : ""}: ${iqScore} IQ — ${levelTitle} (${correctCount}/${total} to'g'ri, vaqt: ${mm}:${ss})`;
    launchIqConfetti();
    renderIqBestBanner();
    if (currentScript === "reformed") scheduleScriptRefresh();
  }

  function startNewIqAttempt() {
    iqState.userName = (document.getElementById("iq-user-name")?.value || iqState.userName || "").trim();
    iqState.questions = buildDynamicIqSession();
    iqState.running = true;
    iqState.index = 0;
    iqState.answers = [];
    iqState.secondsLeft = 600;
    iqState.startTimeMs = Date.now();
    document.getElementById("iq-start-screen").classList.add("hidden");
    document.getElementById("iq-result-screen").classList.add("hidden");
    document.getElementById("iq-quiz-screen").classList.remove("hidden");
    updateIqTimerDisplay();
    renderIqQuestion();
    if (iqState.timerId) clearInterval(iqState.timerId);
    iqState.timerId = setInterval(() => {
      iqState.secondsLeft--;
      updateIqTimerDisplay();
      if (iqState.secondsLeft <= 0) finishIqTest();
    }, 1000);
  }

  document.getElementById("iq-start-btn")?.addEventListener("click", startNewIqAttempt);
  document.getElementById("iq-prev-btn")?.addEventListener("click", () => {
    if (iqState.index > 0) { iqState.index--; renderIqQuestion(); }
  });
  document.getElementById("iq-next-btn")?.addEventListener("click", () => {
    if (iqState.index < iqState.questions.length - 1) { iqState.index++; renderIqQuestion(); }
  });
  document.getElementById("iq-finish-btn")?.addEventListener("click", finishIqTest);
  document.getElementById("iq-retry-btn")?.addEventListener("click", startNewIqAttempt);
  document.getElementById("iq-toggle-review-btn")?.addEventListener("click", (e) => {
    const rev = document.getElementById("iq-review-list");
    const isHidden = rev.classList.toggle("hidden");
    e.target.textContent = isHidden ? "Javoblar tahlilini ko'rish" : "Tahlilni yashirish";
  });
  document.getElementById("iq-copy-result-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(iqState.lastResultText);
      showToast("IQ natijangiz nusxalandi ✓", "success");
    } catch {
      window.prompt("Natijani nusxalang:", iqState.lastResultText);
    }
  });

  // Boshlang'ich ishga tushirish: zarralar kanvasi, alifbo, jonli soat va IQ rekordi
  initParticlesCanvas();
  renderIqBestBanner();
  try {
    const savedScript = localStorage.getItem(SCRIPT_STORAGE_KEY);
    if (savedScript === "reformed") setScript("reformed");
  } catch { /* ignore */ }
  updateLiveGreeting();
  setInterval(updateLiveGreeting, 30000);

  checkSession();
})();
