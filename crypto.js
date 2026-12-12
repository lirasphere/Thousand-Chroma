/* ==========================================================
   作品データの暗号化・復号（このファイルは触らなくて大丈夫です）
   ----------------------------------------------------------
   ・鍵（パスワード）から、PBKDF2（SHA-256・60万回）で暗号の鍵を作ります
   ・作品データは AES-GCM（256ビット）で暗号化します
   ・どちらもブラウザに標準で入っている仕組み（Web Crypto）だけを使い、
     外部のサービスには何も送りません
   ========================================================== */
(function (root) {
  'use strict';

  var ITERATIONS = 600000;
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  function b64e(bytes) {
    bytes = new Uint8Array(bytes);
    var s = '';
    for (var i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function b64d(str) {
    var bin = atob(String(str).replace(/\s/g, ''));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function randomBytes(n) {
    var a = new Uint8Array(n);
    crypto.getRandomValues(a);
    return a;
  }
  function normalizePassword(pw) {
    return String(pw).normalize('NFC').trim();
  }

  // 鍵（文字）→ 暗号の鍵
  function deriveKey(password, saltB64, iterations) {
    return crypto.subtle.importKey('raw', enc.encode(normalizePassword(password)), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: b64d(saltB64), iterations: iterations || ITERATIONS, hash: 'SHA-256' },
          base,
          { name: 'AES-GCM', length: 256 },
          true,
          ['encrypt', 'decrypt']
        );
      });
  }

  // 暗号化したファイル（box）→ 作品データ（間違った鍵なら失敗します）
  function decryptBox(key, box) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(box.iv) }, key, b64d(box.ct))
      .then(function (plain) { return JSON.parse(dec.decode(plain)); });
  }

  // 作品データ → 暗号化したファイル（box）。保存のたびに新しいivを使います
  function encryptBox(key, saltB64, iterations, data) {
    var iv = randomBytes(12);
    return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, enc.encode(JSON.stringify(data)))
      .then(function (ct) {
        return {
          format: 'thousand-chroma-encrypted',
          v: 1,
          kdf: 'PBKDF2-SHA256',
          iterations: iterations || ITERATIONS,
          salt: saltB64,
          iv: b64e(iv),
          ct: b64e(ct)
        };
      });
  }

  function newSalt() { return b64e(randomBytes(16)); }

  // 同じタブの中だけ、作った鍵を覚えておく（ページを移っても入れ直さなくて済むように）
  var SESSION_KEY = 'tc-unlock';
  function rememberKey(key, saltB64) {
    return crypto.subtle.exportKey('raw', key).then(function (raw) {
      try { sessionStorage.setItem(SESSION_KEY, JSON.stringify({ k: b64e(raw), s: saltB64 })); } catch (e) {}
    });
  }
  function recallKey(saltB64) {
    var saved = null;
    try { saved = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); } catch (e) {}
    if (!saved || saved.s !== saltB64) return Promise.resolve(null);
    return crypto.subtle.importKey('raw', b64d(saved.k), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt'])
      .catch(function () { return null; });
  }
  function forgetKey() {
    try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
  }

  root.TCCrypto = {
    ITERATIONS: ITERATIONS,
    deriveKey: deriveKey,
    decryptBox: decryptBox,
    encryptBox: encryptBox,
    newSalt: newSalt,
    rememberKey: rememberKey,
    recallKey: recallKey,
    forgetKey: forgetKey,
    b64e: b64e,
    b64d: b64d
  };
})(typeof window !== 'undefined' ? window : this);
