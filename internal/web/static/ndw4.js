// The router's x-ndw4-interactive sign-in (KeeneticOS 5.2), step by step as the router's own page
// does it. It needs Argon2id, SHA3-512 and HMAC-SHA3-512; the page is served over http, where the
// browser offers no built-in hashing (crypto.subtle), so they are implemented here.
//
// 64-bit words are kept as pairs of 32-bit halves in a Uint32Array: word i is [2i] low, [2i + 1] high.
"use strict";

var TrassaNdw4 = (function () {
  var TWO32 = 4294967296;

  // rotr rotates word i of v right by n bits.
  function rotr(v, i, n) {
    var lo = v[2 * i], hi = v[2 * i + 1];
    if (n === 32) {
      v[2 * i] = hi; v[2 * i + 1] = lo;
    } else if (n < 32) {
      v[2 * i] = (lo >>> n) | (hi << (32 - n));
      v[2 * i + 1] = (hi >>> n) | (lo << (32 - n));
    } else {
      n -= 32;
      v[2 * i] = (hi >>> n) | (lo << (32 - n));
      v[2 * i + 1] = (lo >>> n) | (hi << (32 - n));
    }
  }

  // xorRotr sets word d of v to (d ^ a) rotated right by n bits.
  function xorRotr(v, d, a, n) {
    v[2 * d] ^= v[2 * a];
    v[2 * d + 1] ^= v[2 * a + 1];
    rotr(v, d, n);
  }

  // add3 sets word a of v to a + b + (xlo, xhi), modulo 2^64.
  function add3(v, a, b, xlo, xhi) {
    var lo = v[2 * a] + v[2 * b] + xlo;
    v[2 * a + 1] = v[2 * a + 1] + v[2 * b + 1] + xhi + Math.floor(lo / TWO32);
    v[2 * a] = lo;
  }

  // mul32 returns the 64-bit product of two 32-bit numbers as [low, high].
  function mul32(x, y) {
    var xl = x & 0xffff, xh = x >>> 16, yl = y & 0xffff, yh = y >>> 16;
    var ll = xl * yl, mid = xh * yl + xl * yh + (ll >>> 16);
    return [((mid & 0xffff) * 65536 + (ll & 0xffff)) >>> 0, (xh * yh + Math.floor(mid / 65536)) >>> 0];
  }

  function concat() {
    var n = 0, i;
    for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n), at = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], at); at += arguments[i].length; }
    return out;
  }

  function le32(n) { return new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]); }

  // words reads little-endian 32-bit words from bytes into v.
  function words(bytes, at, v, n) {
    for (var i = 0; i < n; i++) {
      var j = at + 4 * i;
      v[i] = bytes[j] | (bytes[j + 1] << 8) | (bytes[j + 2] << 16) | (bytes[j + 3] << 24);
    }
  }

  function bytesOf(v, n) {
    var out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = v[i >>> 2] >>> (8 * (i & 3));
    return out;
  }

  /* ---- SHA3-512 (FIPS 202) ---- */
  var RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  // Round constants from the FIPS 202 linear feedback shift register, as [low, high] pairs.
  var RC = (function () {
    var rc = new Uint32Array(48), r = 1;
    for (var i = 0; i < 24; i++) {
      for (var j = 0; j < 7; j++) {
        if (r & 1) {
          var bit = (1 << j) - 1;
          if (bit < 32) rc[2 * i] ^= 1 << bit; else rc[2 * i + 1] ^= 1 << (bit - 32);
        }
        r = (r << 1) ^ (r & 0x80 ? 0x71 : 0);
        r &= 0xff;
      }
    }
    return rc;
  })();

  function keccakF(s) {
    var c = new Uint32Array(10), b = new Uint32Array(50), x, y, i;
    for (var round = 0; round < 24; round++) {
      for (x = 0; x < 5; x++) {
        c[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        c[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (x = 0; x < 5; x++) {
        var p = (x + 4) % 5, q = (x + 1) % 5;
        var dlo = c[2 * p] ^ ((c[2 * q] << 1) | (c[2 * q + 1] >>> 31));
        var dhi = c[2 * p + 1] ^ ((c[2 * q + 1] << 1) | (c[2 * q] >>> 31));
        for (y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dlo; s[2 * (x + y) + 1] ^= dhi; }
      }
      // rho and pi: lane (x, y) moves to (y, 2x + 3y) rotated left by RHO.
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          i = x + 5 * y;
          var to = y + 5 * ((2 * x + 3 * y) % 5);
          b[2 * to] = s[2 * i]; b[2 * to + 1] = s[2 * i + 1];
          if (RHO[i]) rotr(b, to, 64 - RHO[i]);
        }
      }
      for (y = 0; y < 25; y += 5) {
        for (x = 0; x < 5; x++) {
          var k1 = y + (x + 1) % 5, k2 = y + (x + 2) % 5;
          s[2 * (y + x)] = b[2 * (y + x)] ^ (~b[2 * k1] & b[2 * k2]);
          s[2 * (y + x) + 1] = b[2 * (y + x) + 1] ^ (~b[2 * k1 + 1] & b[2 * k2 + 1]);
        }
      }
      s[0] ^= RC[2 * round];
      s[1] ^= RC[2 * round + 1];
    }
  }

  var RATE = 72; // SHA3-512 absorbs 72 bytes per permutation; HMAC uses it as the block size

  function sha3(msg) {
    var s = new Uint32Array(50), w = new Uint32Array(18);
    var padded = new Uint8Array((Math.floor(msg.length / RATE) + 1) * RATE);
    padded.set(msg);
    padded[msg.length] ^= 0x06;
    padded[padded.length - 1] ^= 0x80;
    for (var at = 0; at < padded.length; at += RATE) {
      words(padded, at, w, 18);
      for (var i = 0; i < 18; i++) s[i] ^= w[i];
      keccakF(s);
    }
    return bytesOf(s, 64);
  }

  function hmac(key, msg) {
    if (key.length > RATE) key = sha3(key);
    var inner = new Uint8Array(RATE), outer = new Uint8Array(RATE);
    for (var i = 0; i < RATE; i++) {
      var k = i < key.length ? key[i] : 0;
      inner[i] = k ^ 0x36;
      outer[i] = k ^ 0x5c;
    }
    return sha3(concat(outer, sha3(concat(inner, msg))));
  }

  /* ---- BLAKE2b (RFC 7693), as Argon2 needs it: no key ---- */
  var IV = new Uint32Array([
    0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
    0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19]);
  var SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]];

  function mix(v, m, a, b, c, d, x, y) {
    add3(v, a, b, m[2 * x], m[2 * x + 1]); xorRotr(v, d, a, 32);
    add3(v, c, d, 0, 0); xorRotr(v, b, c, 24);
    add3(v, a, b, m[2 * y], m[2 * y + 1]); xorRotr(v, d, a, 16);
    add3(v, c, d, 0, 0); xorRotr(v, b, c, 63);
  }

  function compress(h, block, at, count, last) {
    var v = new Uint32Array(32), m = new Uint32Array(32), i;
    v.set(h); v.set(IV, 16);
    v[24] ^= count >>> 0;
    v[25] ^= Math.floor(count / TWO32);
    if (last) { v[28] = ~v[28]; v[29] = ~v[29]; }
    words(block, at, m, 32);
    for (var r = 0; r < 12; r++) {
      var s = SIGMA[r % 10];
      mix(v, m, 0, 4, 8, 12, s[0], s[1]); mix(v, m, 1, 5, 9, 13, s[2], s[3]);
      mix(v, m, 2, 6, 10, 14, s[4], s[5]); mix(v, m, 3, 7, 11, 15, s[6], s[7]);
      mix(v, m, 0, 5, 10, 15, s[8], s[9]); mix(v, m, 1, 6, 11, 12, s[10], s[11]);
      mix(v, m, 2, 7, 8, 13, s[12], s[13]); mix(v, m, 3, 4, 9, 14, s[14], s[15]);
    }
    for (i = 0; i < 32; i++) h[i] ^= v[i] ^ v[i + 16];
  }

  function blake2b(msg, outLen) {
    var h = new Uint32Array(IV);
    h[0] ^= 0x01010000 ^ outLen;
    var at = 0;
    for (; msg.length - at > 128; at += 128) compress(h, msg, at, at + 128, false);
    var last = new Uint8Array(128);
    last.set(msg.subarray(at));
    compress(h, last, 0, msg.length, true);
    return bytesOf(h, outLen);
  }

  /* ---- Argon2id (RFC 9106), version 0x13, one lane, no secret or associated data ---- */
  // hashLong is H' of RFC 9106: a hash of any length from BLAKE2b.
  function hashLong(x, len) {
    var input = concat(le32(len), x);
    if (len <= 64) return blake2b(input, len);
    var out = new Uint8Array(len), r = Math.ceil(len / 32) - 2;
    var v = blake2b(input, 64);
    out.set(v.subarray(0, 32), 0);
    for (var i = 1; i < r; i++) {
      v = blake2b(v, 64);
      out.set(v.subarray(0, 32), 32 * i);
    }
    out.set(blake2b(v, len - 32 * r), 32 * r);
    return out;
  }

  // blamka sets word a of v to a + b + 2 * low32(a) * low32(b), modulo 2^64.
  function blamka(v, a, b) {
    var p = mul32(v[2 * a], v[2 * b]);
    add3(v, a, b, (p[0] << 1) >>> 0, ((p[1] << 1) | (p[0] >>> 31)) >>> 0);
  }

  function gb(v, a, b, c, d) {
    blamka(v, a, b); xorRotr(v, d, a, 32);
    blamka(v, c, d); xorRotr(v, b, c, 24);
    blamka(v, a, b); xorRotr(v, d, a, 16);
    blamka(v, c, d); xorRotr(v, b, c, 63);
  }

  function round(v, w) {
    gb(v, w[0], w[4], w[8], w[12]); gb(v, w[1], w[5], w[9], w[13]);
    gb(v, w[2], w[6], w[10], w[14]); gb(v, w[3], w[7], w[11], w[15]);
    gb(v, w[0], w[5], w[10], w[15]); gb(v, w[1], w[6], w[11], w[12]);
    gb(v, w[2], w[7], w[8], w[13]); gb(v, w[3], w[4], w[9], w[14]);
  }

  // The word indices of the 16 rounds of the Argon2 compression: first the eight rows of 16
  // consecutive words, then the eight columns of word pairs.
  var ROUNDS = (function () {
    var all = [], i, j;
    for (i = 0; i < 8; i++) {
      var row = [];
      for (j = 0; j < 16; j++) row.push(16 * i + j);
      all.push(row);
    }
    for (i = 0; i < 8; i++) {
      var col = [];
      for (j = 0; j < 8; j++) col.push(2 * i + 16 * j, 2 * i + 16 * j + 1);
      all.push(col);
    }
    return all;
  })();

  // fill sets block out to G(x, y), XORed into its old value when xorInto is set. Blocks are
  // Uint32Array views of 256 words (1 KiB).
  function fill(x, y, out, xorInto) {
    var r = new Uint32Array(256), z = new Uint32Array(256), i;
    for (i = 0; i < 256; i++) r[i] = x[i] ^ y[i];
    z.set(r);
    if (xorInto) for (i = 0; i < 256; i++) z[i] ^= out[i];
    for (i = 0; i < 16; i++) round(r, ROUNDS[i]);
    for (i = 0; i < 256; i++) out[i] = z[i] ^ r[i];
  }

  // mulHi returns the high 32 bits of the product of two 32-bit numbers.
  function mulHi(x, y) { return mul32(x, y)[1]; }

  function argon2id(password, salt, iter, memcost) {
    var tagLen = 64;
    var q = 4 * Math.floor(memcost / 4), seg = q / 4; // blocks in the lane, blocks in a segment
    var h0 = blake2b(concat(le32(1), le32(tagLen), le32(memcost), le32(iter), le32(0x13), le32(2),
      le32(password.length), password, le32(salt.length), salt, le32(0), le32(0)), 64);
    var mem = new Uint32Array(256 * q);
    function block(i) { return mem.subarray(256 * i, 256 * (i + 1)); }
    words(hashLong(concat(h0, le32(0), le32(0)), 1024), 0, block(0), 256);
    words(hashLong(concat(h0, le32(1), le32(0)), 1024), 0, block(1), 256);
    var zero = new Uint32Array(256), input = new Uint32Array(256), addr = new Uint32Array(256);
    function nextAddresses() {
      input[12]++;
      fill(zero, input, addr, false);
      fill(zero, addr, addr, false);
    }
    for (var pass = 0; pass < iter; pass++) {
      for (var slice = 0; slice < 4; slice++) {
        // Argon2id: the first half of the first pass picks reference blocks independently of the data.
        var independent = pass === 0 && slice < 2;
        var first = pass === 0 && slice === 0 ? 2 : 0;
        if (independent) {
          input.fill(0);
          input[0] = pass; input[4] = slice; input[6] = q; input[8] = iter; input[10] = 2;
          if (first) nextAddresses();
        }
        for (var i = first; i < seg; i++) {
          var cur = slice * seg + i, prev = cur === 0 ? q - 1 : cur - 1, j1;
          if (independent) {
            if (i % 128 === 0) nextAddresses();
            j1 = addr[2 * (i % 128)];
          } else {
            j1 = mem[256 * prev];
          }
          var area = pass === 0 ? (slice === 0 ? i - 1 : slice * seg + i - 1) : q - seg + i - 1;
          var rel = area - 1 - mulHi(area, mulHi(j1, j1));
          var start = pass !== 0 && slice !== 3 ? (slice + 1) * seg : 0;
          fill(block(prev), block((start + rel) % q), block(cur), pass !== 0);
        }
      }
    }
    return hashLong(bytesOf(block(q - 1), 1024), tagLen);
  }

  /* ---- The sign-in ---- */
  function utf8(s) { return new TextEncoder().encode(s); }

  function b64(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function unb64(s) {
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function xor(a, b) {
    var out = new Uint8Array(a.length);
    for (var i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
    return out;
  }

  function same(a, b) {
    if (a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  // keys answers the router's first reply (salt, server nonce and Argon2id cost) to a sign-in begun
  // with clientNonce. It returns the proof of the password and signatureProof, which checks the
  // router's signature: null means the signature was not made with this password.
  function keys(login, password, clientNonce, params) {
    var c = argon2id(utf8(password), unb64(params.salt), params.iter, params.memcost);
    var clientKey = hmac(c, utf8("NDW4 Interactive Client Key"));
    var storedKey = sha3(clientKey);
    var serverKey = hmac(c, utf8("NDW4 Interactive Server Key"));
    var auth = "login1=" + login + ",nonce1=" + clientNonce + ";iter2=" + params.iter + ",memcost2=" + params.memcost +
      ",nonce2=" + params.nonce + ",salt2=" + params.salt + ";login3=" + login + ",nonce3=" + params.nonce;
    return {
      proof: b64(xor(clientKey, hmac(storedKey, utf8(auth)))),
      signatureProof: function (signature) {
        var sig;
        try { sig = unb64(signature); } catch (e) { return null; }
        if (!same(hmac(serverKey, utf8(auth)), sig)) return null;
        return b64(xor(clientKey, hmac(storedKey, utf8(auth + ";signature4=" + signature))));
      }
    };
  }

  function randomBytes(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  // signIn signs in to the trassa page with the router's login and password. api(method, path, body)
  // calls the trassa server, which passes each step to the router; random(n) gives n random bytes.
  // The router's own page tries x-ndw4 first: a password kept for x-ndw4 no longer works with x-ndw2.
  // A password set before x-ndw4 is not kept for it, and then only x-ndw2 signs in.
  async function signIn(api, login, password, random) {
    var ch = await api("GET", "/api/login");
    if (ch.ndw4) {
      var nonce = b64((random || randomBytes)(16));
      var p = await api("POST", "/api/login/ndw4", { id: ch.id, login: login, nonce: nonce });
      if (p.ndw4) {
        var k = keys(login, password, nonce, p);
        var s = await api("POST", "/api/login/ndw4/proof", { id: ch.id, proof: k.proof });
        // A signature that does not fit means a wrong password; the server hears of it as an empty answer.
        await api("POST", "/api/login/ndw4/finish", { id: ch.id, signatureProof: k.signatureProof(s.signature) || "" });
        return;
      }
      ch = await api("GET", "/api/login");
    }
    await api("POST", "/api/login", { id: ch.id, login: login, response: TrassaHash.response(login, password, ch.realm, ch.challenge) });
  }

  return { sha3: sha3, hmac: hmac, blake2b: blake2b, argon2id: argon2id, keys: keys, signIn: signIn };
})();
