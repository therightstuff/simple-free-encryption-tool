var sfetNoble = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __esm = (fn, res, err) => function __init() {
    if (err) throw err[0];
    try {
      return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
    } catch (e) {
      throw err = [e], e;
    }
  };
  var __commonJS = (cb, mod2) => function __require() {
    try {
      return mod2 || (0, cb[__getOwnPropNames(cb)[0]])((mod2 = { exports: {} }).exports, mod2), mod2.exports;
    } catch (e) {
      throw mod2 = 0, e;
    }
  };
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };

  // src/provider-names.js
  var require_provider_names = __commonJS({
    "src/provider-names.js"(exports, module) {
      module.exports = Object.freeze({
        WEB: "Web Crypto",
        NODE: "node:crypto",
        NOBLE: "Noble"
      });
    }
  });

  // src/suites.js
  var require_suites = __commonJS({
    "src/suites.js"(exports, module) {
      var suites = Object.freeze({
        X25519: "x25519",
        ED25519: "ed25519",
        P256: "p256",
        P384: "p384",
        ECDSA_256: "ecdsa256",
        ECDSA_384: "ecdsa384",
        ML_KEM_768: "mlkem768",
        ML_DSA_65: "mldsa65",
        DUAL_1: "dual1",
        XWING_10: "xwing10"
      });
      var dualComponents = Object.freeze([suites.ED25519, suites.ML_DSA_65]);
      var signing = /* @__PURE__ */ new Set([...dualComponents, suites.ECDSA_256, suites.ECDSA_384, suites.DUAL_1]);
      var agreement = /* @__PURE__ */ new Set([suites.P256, suites.P384, suites.X25519]);
      var experimental = /* @__PURE__ */ new Set([suites.ML_KEM_768, suites.ML_DSA_65, suites.DUAL_1, suites.XWING_10]);
      module.exports = { suites, dualComponents, signing, agreement, experimental };
    }
  });

  // node_modules/@noble/hashes/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function _checkOutputLength(length, title = "outputLen") {
    anumber(length, title);
    if (length >= 2 ** 29)
      throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
    return length;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber(length, "length");
    const bytes = isBytes(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function ahash(h) {
    if (typeof h !== "function" || typeof h.create !== "function")
      throw new TypeError("expected hash wrapped by utils.createHasher");
    if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
      throw new TypeError("expected a byte-stream hash");
    anumber(h.outputLen);
    anumber(h.blockLen);
    if (h.outputLen < 1 || h.blockLen < 1)
      throw new Error("hash blockLen / outputLen must be >= 1");
  }
  function aexists(instance, checkFinished = true) {
    if (checkFinished !== true && checkFinished !== false)
      throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  function bytesToHex(bytes) {
    abytes(bytes);
    if (hasHexBuiltin)
      return bytes.toHex();
    const batch = [];
    let hex = "";
    for (const byte of bytes) {
      batch.push(hexes[byte]);
      if (batch.length === 4096) {
        hex += batch.join("");
        batch.length = 0;
      }
    }
    return hex + batch.join("");
  }
  function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 : ch >= 65 && ch <= 70 ? ch - (65 - 10) : ch >= 97 && ch <= 102 ? ch - (97 - 10) : void 0;
  }
  function hexToBytes(hex) {
    if (typeof hex !== "string")
      throw new TypeError("hex string expected, got " + typeof hex);
    if (hasHexBuiltin) {
      try {
        return Uint8Array.fromHex(hex);
      } catch (error) {
        if (error instanceof SyntaxError)
          throw new RangeError(error.message);
        throw error;
      }
    }
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
      throw new RangeError("hex string expected, got unpadded hex of length " + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = asciiToBase16(hex.charCodeAt(hi));
      const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) {
        const char = hex[hi] + hex[hi + 1];
        throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array[ai] = n1 * 16 + n2;
    }
    return array;
  }
  function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts", keys = []) {
    aopts(defaults, "defaults");
    if (opts !== void 0)
      aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
    if (opts === void 0)
      return merged;
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
      return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
      if (hasOwn(opts, k)) {
        if (!Object.prototype.propertyIsEnumerable.call(opts, k))
          merged[k] = opts[k];
      } else if (k in opts) {
        for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
          if (!hasOwn(p, k))
            continue;
          if (p === Object.prototype)
            break;
          throw new TypeError(`"${k}" option must be an own property`);
        }
      }
    }
    return merged;
  }
  function _hashOnce(hash, message) {
    try {
      _checkOutputLength(hash.outputLen);
      return hash.update(message).digest();
    } catch (error) {
      hash.destroy();
      throw error;
    }
  }
  function _digestOutput(hash) {
    let out;
    try {
      out = new Uint8Array(_checkOutputLength(hash.outputLen));
      hash.digestInto(out);
      return out;
    } catch (error) {
      if (out)
        clean(out);
      hash.destroy();
      throw error;
    }
  }
  function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) => (
      // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
      // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
      // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
      onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
    );
    return Object.freeze(Object.assign(oneShot, stateful));
  }
  function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
      Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
      const h = hashCons(opts);
      try {
        return h.update(msg).digest();
      } catch (error) {
        h.destroy();
        throw error;
      }
    };
    return _initHasher(hashC, hashCons, info);
  }
  function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
  }
  function randomBytes(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var atitle, hasOwn, aobject, aopts, isLE, swap32IfBE, hasHexBuiltin, hexes, oidNist;
  var init_utils = __esm({
    "node_modules/@noble/hashes/utils.js"() {
      atitle = (title) => title ? `"${title}" ` : "";
      hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
      aobject = (value, label) => {
        if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
          throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
      };
      aopts = (value, label) => {
        aobject(value, label);
        if (ArrayBuffer.isView(value))
          throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
        if (hasOwn(value, "__proto__"))
          throw new TypeError(`"${label}.__proto__" is not allowed`);
      };
      isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
      swap32IfBE = isLE ? (u) => u : byteSwap32;
      hasHexBuiltin = /* @__PURE__ */ (() => (
        // @ts-ignore
        typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
      ))();
      hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
      oidNist = (suffix) => ({
        // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
        // Larger suffix values would need base-128 OID encoding and a different length byte.
        oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
      });
    }
  });

  // node_modules/@noble/curves/utils.js
  function aarray(item, title, inner = () => {
  }) {
    if (!Array.isArray(item))
      throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
    for (let i = 0; i < item.length; i++)
      inner(item[i], `${title}[${i}]`);
    return item;
  }
  function astring(value, title = "") {
    if (typeof value !== "string") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected string, got type=" + typeof value);
    }
    return value;
  }
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || ArrayBuffer.isView(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function _getOwnOption(options, key) {
    const o = options;
    if (hasOwn2(o, key))
      return options[key];
    if (!(key in o))
      return void 0;
    for (let p = Object.getPrototypeOf(o); p !== null; p = Object.getPrototypeOf(p)) {
      if (!hasOwn2(p, key))
        continue;
      if (p === Object.prototype)
        return void 0;
      throw new TypeError(`param "${String(key)}" is invalid: expected own property`);
    }
    return void 0;
  }
  function afunction(value, title) {
    if (typeof value !== "function")
      throw new TypeError(`"${title}" is invalid: expected function, got ${typeof value}`);
    return value;
  }
  function abool2(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abignumber(n) {
    if (typeof n === "bigint") {
      if (!isPosBig(n))
        throw new RangeError("positive bigint expected, got " + n);
    } else
      anumber2(n);
    return n;
  }
  function asafenumber(value, title = "") {
    if (typeof value !== "number") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected number, got type=" + typeof value);
    }
    if (!Number.isSafeInteger(value)) {
      const prefix = title && `"${title}" `;
      throw new RangeError(prefix + "expected safe integer, got " + value);
    }
  }
  function numberToHexUnpadded(num) {
    const hex = abignumber(num).toString(16);
    return hex.length & 1 ? "0" + hex : hex;
  }
  function hexToNumber(hex) {
    if (typeof hex !== "string")
      throw new TypeError("hex string expected, got " + typeof hex);
    return hex === "" ? _0n : BigInt("0x" + hex);
  }
  function bytesToNumberBE(bytes) {
    return hexToNumber(bytesToHex(bytes));
  }
  function bytesToNumberLE(bytes) {
    return hexToNumber(bytesToHex(copyBytes(abytes(bytes)).reverse()));
  }
  function numberToBytesBE(n, len) {
    anumber(len);
    if (len === 0)
      throw new Error("zero output length is invalid");
    n = abignumber(n);
    const expectedLen = len * 2;
    const hex = n.toString(16);
    if (hex.length > expectedLen)
      throw new RangeError("number is too large");
    return hexToBytes(hex.padStart(expectedLen, "0"));
  }
  function numberToBytesLE(n, len) {
    return numberToBytesBE(n, len).reverse();
  }
  function copyBytes(bytes) {
    return Uint8Array.from(abytes2(bytes));
  }
  function asciiToBytes(ascii) {
    if (typeof ascii !== "string")
      throw new TypeError("ascii string expected, got " + typeof ascii);
    return Uint8Array.from(ascii, (c, i) => {
      const charCode = c.charCodeAt(0);
      if (c.length !== 1 || charCode > 127) {
        throw new RangeError(`string contains non-ASCII character "${ascii[i]}" with code ${charCode} at position ${i}`);
      }
      return charCode;
    });
  }
  function isPosBig(n) {
    return typeof n === "bigint" && _0n <= n;
  }
  function inRange(n, min, max) {
    return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
  }
  function aInRange(title, n, min, max) {
    if (!inRange(n, min, max))
      throw new RangeError("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
  }
  function bitLen(n) {
    if (n < _0n)
      throw new Error("expected non-negative bigint, got " + n);
    return n === _0n ? 0 : n.toString(2).length;
  }
  function createHmacDrbg(hashLen, qByteLen, hmacFn) {
    anumber(hashLen, "hashLen");
    anumber(qByteLen, "qByteLen");
    if (typeof hmacFn !== "function")
      throw new TypeError("hmacFn must be a function");
    const u8n = (len) => new Uint8Array(len);
    const NULL = Uint8Array.of();
    const byte0 = Uint8Array.of(0);
    const byte1 = Uint8Array.of(1);
    const _maxDrbgIters = 1e3;
    let v = u8n(hashLen);
    let k = u8n(hashLen);
    let i = 0;
    const reset = () => {
      v.fill(1);
      k.fill(0);
      i = 0;
    };
    const h = (...msgs) => hmacFn(k, concatBytes2(v, ...msgs));
    const reseed = (seed = NULL) => {
      k = h(byte0, seed);
      v = h();
      if (seed.length === 0)
        return;
      k = h(byte1, seed);
      v = h();
    };
    const gen = () => {
      if (i++ >= _maxDrbgIters)
        throw new Error("drbg: tried max amount of iterations");
      let len = 0;
      const out = [];
      while (len < qByteLen) {
        v = h();
        const sl = v.slice();
        out.push(sl);
        len += v.length;
      }
      return concatBytes2(...out);
    };
    const genUntil = (seed, pred) => {
      reset();
      reseed(seed);
      let res = void 0;
      while ((res = pred(gen())) === void 0)
        reseed();
      reset();
      return res;
    };
    return genUntil;
  }
  function validateObject(object, fields = {}, optFields = {}, title = "object") {
    aobject2(object, title);
    aobject2(fields, "fields");
    aobject2(optFields, "optFields");
    function checkField(fieldName, expectedType, isOpt) {
      const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
      let val;
      if (!isOpt && expectedType === "function") {
        val = object[fieldName];
      } else {
        try {
          val = _getOwnOption(object, fieldName);
        } catch {
          throw new TypeError(`${label} is invalid: expected own property`);
        }
      }
      if (isOpt && val === void 0)
        return;
      const current = typeof val;
      if (current !== expectedType || val === null)
        throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
  }
  var abytes2, anumber2, hasOwn2, bytesToHex2, concatBytes2, hexToBytes2, isBytes2, randomBytes2, _0n, _1n, atitle2, bitMask;
  var init_utils2 = __esm({
    "node_modules/@noble/curves/utils.js"() {
      init_utils();
      abytes2 = (value, length, title) => abytes(value, length, title);
      anumber2 = anumber;
      hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
      bytesToHex2 = bytesToHex;
      concatBytes2 = (...arrays) => concatBytes(...arrays);
      hexToBytes2 = (hex) => hexToBytes(hex);
      isBytes2 = isBytes;
      randomBytes2 = (bytesLength) => randomBytes(bytesLength);
      _0n = /* @__PURE__ */ BigInt(0);
      _1n = /* @__PURE__ */ BigInt(1);
      atitle2 = (title) => title ? `"${title}" ` : "";
      bitMask = (n) => {
        anumber2(n, "n");
        return (_1n << BigInt(n)) - _1n;
      };
    }
  });

  // node_modules/@noble/curves/abstract/modular.js
  function mod(a, b) {
    if (b <= _0n2)
      throw new Error("mod: expected positive modulus, got " + b);
    const result = a % b;
    return result >= _0n2 ? result : b + result;
  }
  function pow(num, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow: expected modulus > 1, got " + modulo);
    if (typeof power !== "bigint")
      throw new TypeError("invalid exponent: expected bigint, got " + typeof power);
    if (power < _0n2)
      throw new Error("invalid exponent, negatives unsupported");
    if (power === _0n2)
      return _1n2;
    if (power === _1n2)
      return num;
    let d = num % modulo;
    if (d < _0n2)
      d += modulo;
    if (power < POW_WINDOWED_MIN) {
      let p2 = _1n2;
      while (power > _0n2) {
        if (power & _1n2)
          p2 = p2 * d % modulo;
        d = d * d % modulo;
        power >>= _1n2;
      }
      return p2;
    }
    const digits = [];
    while (power > _0n2) {
      digits.push(Number(power & _15n));
      power >>= _4n;
    }
    const table = new Array(16);
    table[0] = _1n2;
    table[1] = d;
    for (let i = 2; i < 16; i++)
      table[i] = table[i - 1] * d % modulo;
    let p = table[digits[digits.length - 1]];
    for (let w = digits.length - 2; w >= 0; w--) {
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      const digit = digits[w];
      if (digit !== 0)
        p = p * table[digit] % modulo;
    }
    return p;
  }
  function pow2(x, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow2: expected modulus > 1, got " + modulo);
    if (power < _0n2)
      throw new Error("pow2: expected non-negative exponent, got " + power);
    let res = x;
    while (power-- > _0n2) {
      res *= res;
      res %= modulo;
    }
    return res;
  }
  function invert(number, modulo) {
    if (number === _0n2)
      throw new Error("invert: expected non-zero number");
    if (modulo <= _1n2)
      throw new Error("invert: expected modulus > 1, got " + modulo);
    let a = mod(number, modulo);
    let b = modulo;
    let x = _0n2, u = _1n2;
    while (a !== _0n2) {
      const q = b / a;
      const r = b - a * q;
      const m = x - u * q;
      b = a, a = r, x = u, u = m;
    }
    const gcd = b;
    if (gcd !== _1n2)
      throw new Error("invert: does not exist");
    return mod(x, modulo);
  }
  function invertCt(a, prime) {
    if (prime <= _1n2)
      throw new Error("invertCt: expected prime modulus > 1, got " + prime);
    const an = mod(a, prime);
    if (an === _0n2)
      throw new Error("invertCt: expected non-zero number");
    const inverse = pow(an, prime - _2n, prime);
    if (mod(an * inverse, prime) !== _1n2)
      throw new Error("invertCt: does not exist");
    return inverse;
  }
  function assertIsSquare(Fp, root, n) {
    const F3 = Fp;
    if (!F3.eql(F3.sqr(root), n))
      throw new Error("Cannot find square root");
  }
  function aoddModulus(order, fnName) {
    if ((order & _1n2) === _0n2)
      throw new Error(fnName + ": expected odd modulus, got " + order);
  }
  function sqrt3mod4(Fp, n) {
    const F3 = Fp;
    const p1div4 = (F3.ORDER + _1n2) / _4n;
    const root = F3.pow(n, p1div4);
    assertIsSquare(F3, root, n);
    return root;
  }
  function sqrt5mod8(Fp, n) {
    const F3 = Fp;
    const p5div8 = (F3.ORDER - _5n) / _8n;
    const n2 = F3.mul(n, _2n);
    const v = F3.pow(n2, p5div8);
    const nv = F3.mul(n, v);
    const i = F3.mul(F3.mul(nv, _2n), v);
    const root = F3.mul(nv, F3.sub(i, F3.ONE));
    assertIsSquare(F3, root, n);
    return root;
  }
  function sqrt9mod16(P) {
    const Fp_ = Field(P);
    const tn = tonelliShanks(P);
    const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
    const c2 = tn(Fp_, c1);
    const c3 = tn(Fp_, Fp_.neg(c1));
    const c4 = (P + _7n) / _16n;
    return ((Fp, n) => {
      const F3 = Fp;
      let tv1 = F3.pow(n, c4);
      let tv2 = F3.mul(tv1, c1);
      const tv3 = F3.mul(tv1, c2);
      const tv4 = F3.mul(tv1, c3);
      const e1 = F3.eql(F3.sqr(tv2), n);
      const e2 = F3.eql(F3.sqr(tv3), n);
      tv1 = F3.cmov(tv1, tv2, e1);
      tv2 = F3.cmov(tv4, tv3, e2);
      const e3 = F3.eql(F3.sqr(tv2), n);
      const root = F3.cmov(tv1, tv2, e3);
      assertIsSquare(F3, root, n);
      return root;
    });
  }
  function tonelliShanks(P) {
    if (P < _3n)
      throw new Error("sqrt is not defined for small field");
    aoddModulus(P, "tonelliShanks");
    let Q3 = P - _1n2;
    let S = 0;
    while (Q3 % _2n === _0n2) {
      Q3 /= _2n;
      S++;
    }
    let Z = _2n;
    const _Fp = Field(P);
    while (FpLegendre(_Fp, Z) === 1) {
      if (Z++ > 1e3)
        throw new Error("Cannot find square root: probably non-prime P");
    }
    if (S === 1)
      return sqrt3mod4;
    let cc = _Fp.pow(Z, Q3);
    const Q1div2 = (Q3 + _1n2) / _2n;
    return function tonelliSlow(Fp, n) {
      const F3 = Fp;
      if (F3.is0(n))
        return n;
      if (FpLegendre(F3, n) !== 1)
        throw new Error("Cannot find square root");
      let M = S;
      let c = F3.mul(F3.ONE, cc);
      let t = F3.pow(n, Q3);
      let R = F3.pow(n, Q1div2);
      while (!F3.eql(t, F3.ONE)) {
        if (F3.is0(t))
          throw new Error("Cannot find square root: probably non-prime P");
        let i = 1;
        let t_tmp = F3.sqr(t);
        while (!F3.eql(t_tmp, F3.ONE)) {
          i++;
          t_tmp = F3.sqr(t_tmp);
          if (i === M)
            throw new Error("Cannot find square root");
        }
        const exponent = _1n2 << BigInt(M - i - 1);
        const b = F3.pow(c, exponent);
        M = i;
        c = F3.sqr(b);
        t = F3.mul(t, c);
        R = F3.mul(R, b);
      }
      return R;
    };
  }
  function FpSqrt(P) {
    aoddModulus(P, "Fp.sqrt");
    if (P % _4n === _3n)
      return sqrt3mod4;
    if (P % _8n === _5n)
      return sqrt5mod8;
    if (P % _16n === _9n)
      return sqrt9mod16(P);
    return tonelliShanks(P);
  }
  function validateField(field) {
    aobject2(field, "field");
    if (typeof field.ORDER !== "bigint")
      throw new TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof field.ORDER);
    asafenumber(field.BYTES, "BYTES");
    asafenumber(field.BITS, "BITS");
    for (const name of FIELD_FIELDS)
      afunction(field[name], "field." + name);
    if (field.BYTES < 1 || field.BITS < 1)
      throw new Error("invalid field: expected BYTES/BITS > 0");
    if (field.ORDER <= _1n2)
      throw new Error("invalid field: expected ORDER > 1, got " + field.ORDER);
    return field;
  }
  function FpInvertBatch(Fp, nums, passZero = false) {
    validateField(Fp);
    aarray(nums, "nums");
    abool2(passZero, "passZero");
    const F3 = Fp;
    const inverted = new Array(nums.length).fill(passZero ? F3.ZERO : void 0);
    const multipliedAcc = nums.reduce((acc, num, i) => {
      if (F3.is0(num))
        return acc;
      inverted[i] = acc;
      return F3.mul(acc, num);
    }, F3.ONE);
    const invertedAcc = F3.inv(multipliedAcc);
    nums.reduceRight((acc, num, i) => {
      if (F3.is0(num))
        return acc;
      inverted[i] = F3.mul(acc, inverted[i]);
      return F3.mul(acc, num);
    }, invertedAcc);
    return inverted;
  }
  function FpLegendre(Fp, n) {
    validateField(Fp);
    const F3 = Fp;
    aoddModulus(F3.ORDER, "FpLegendre");
    const p1mod2 = (F3.ORDER - _1n2) / _2n;
    const powered = F3.pow(n, p1mod2);
    const yes = F3.eql(powered, F3.ONE);
    const zero = F3.eql(powered, F3.ZERO);
    const no = F3.eql(powered, F3.neg(F3.ONE));
    if (!yes && !zero && !no)
      throw new Error("invalid Legendre symbol result");
    return yes ? 1 : zero ? 0 : -1;
  }
  function nLength(n, nBitLength) {
    if (nBitLength !== void 0)
      anumber2(nBitLength);
    if (n <= _0n2)
      throw new Error("invalid n length: expected positive n, got " + n);
    if (nBitLength !== void 0 && nBitLength < 1)
      throw new Error("invalid n length: expected positive bit length, got " + nBitLength);
    const bits = bitLen(n);
    if (nBitLength !== void 0 && nBitLength < bits)
      throw new Error(`invalid n length: expected nBitLength (${nBitLength}) >= bitLen(n) (${bits})`);
    const _nBitLength = nBitLength !== void 0 ? nBitLength : bits;
    const nByteLength = Math.ceil(_nBitLength / 8);
    return { nBitLength: _nBitLength, nByteLength };
  }
  function Field(ORDER, opts = {}) {
    Object.freeze(_Field.prototype);
    return new _Field(ORDER, opts);
  }
  function getFieldBytesLength(fieldOrder) {
    if (typeof fieldOrder !== "bigint")
      throw new Error("field order must be bigint");
    if (fieldOrder <= _1n2)
      throw new Error("field order must be greater than 1");
    const bitLength = bitLen(fieldOrder - _1n2);
    return Math.ceil(bitLength / 8);
  }
  function getMinHashLength(fieldOrder) {
    const length = getFieldBytesLength(fieldOrder);
    return length + Math.ceil(length / 2);
  }
  function mapHashToField(key, fieldOrder, isLE2 = false) {
    abytes2(key);
    abool2(isLE2, "isLE");
    const len = key.length;
    const fieldLen = getFieldBytesLength(fieldOrder);
    const minLen = Math.max(getMinHashLength(fieldOrder), 16);
    if (len < minLen || len > 1024)
      throw new Error("expected " + minLen + "-1024 bytes of input, got " + len);
    const num = isLE2 ? bytesToNumberLE(key) : bytesToNumberBE(key);
    const reduced = mod(num, fieldOrder - _1n2) + _1n2;
    return isLE2 ? numberToBytesLE(reduced, fieldLen) : numberToBytesBE(reduced, fieldLen);
  }
  var _0n2, _1n2, _2n, _3n, _4n, _5n, _7n, _8n, _9n, _15n, _16n, POW_WINDOWED_MIN, isNegativeLE, FIELD_FIELDS, FIELD_SQRT, _Field;
  var init_modular = __esm({
    "node_modules/@noble/curves/abstract/modular.js"() {
      init_utils2();
      _0n2 = /* @__PURE__ */ BigInt(0);
      _1n2 = /* @__PURE__ */ BigInt(1);
      _2n = /* @__PURE__ */ BigInt(2);
      _3n = /* @__PURE__ */ BigInt(3);
      _4n = /* @__PURE__ */ BigInt(4);
      _5n = /* @__PURE__ */ BigInt(5);
      _7n = /* @__PURE__ */ BigInt(7);
      _8n = /* @__PURE__ */ BigInt(8);
      _9n = /* @__PURE__ */ BigInt(9);
      _15n = /* @__PURE__ */ BigInt(15);
      _16n = /* @__PURE__ */ BigInt(16);
      POW_WINDOWED_MIN = /* @__PURE__ */ BigInt("0x10000000000000000");
      isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
      FIELD_FIELDS = [
        "create",
        "isValid",
        "is0",
        "neg",
        "inv",
        "sqrt",
        "sqr",
        "eql",
        "add",
        "sub",
        "mul",
        "pow",
        "div",
        "addN",
        "subN",
        "mulN",
        "sqrN"
      ];
      FIELD_SQRT = /* @__PURE__ */ new WeakMap();
      _Field = class {
        ORDER;
        BITS;
        BYTES;
        isLE;
        ZERO = _0n2;
        ONE = _1n2;
        _lengths;
        _mod;
        constructor(ORDER, opts = {}) {
          if (ORDER <= _1n2)
            throw new Error("invalid field: expected ORDER > 1, got " + ORDER);
          let _nbitLength = void 0;
          this.isLE = false;
          validateObject(opts, {}, {
            BITS: "number",
            sqrt: "function",
            isLE: "boolean",
            allowedLengths: "object",
            modFromBytes: "boolean"
          });
          const BITS = _getOwnOption(opts, "BITS");
          const sqrt = _getOwnOption(opts, "sqrt");
          const isLE2 = _getOwnOption(opts, "isLE");
          const allowedLengths = _getOwnOption(opts, "allowedLengths");
          const modFromBytes = _getOwnOption(opts, "modFromBytes");
          if (typeof BITS === "number")
            _nbitLength = BITS;
          if (typeof sqrt === "function")
            Object.defineProperty(this, "sqrt", { value: sqrt, enumerable: true });
          if (typeof isLE2 === "boolean")
            this.isLE = isLE2;
          if (allowedLengths)
            this._lengths = Object.freeze(allowedLengths.slice());
          if (typeof modFromBytes === "boolean")
            this._mod = modFromBytes;
          const { nBitLength, nByteLength } = nLength(ORDER, _nbitLength);
          if (nByteLength > 2048)
            throw new Error("invalid field: expected ORDER of <= 2048 bytes");
          this.ORDER = ORDER;
          this.BITS = nBitLength;
          this.BYTES = nByteLength;
          Object.freeze(this);
        }
        create(num) {
          return mod(num, this.ORDER);
        }
        isValid(num) {
          if (typeof num !== "bigint")
            throw new TypeError("invalid field element: expected bigint, got " + typeof num);
          return _0n2 <= num && num < this.ORDER;
        }
        is0(num) {
          return num === _0n2;
        }
        // is valid and invertible
        isValidNot0(num) {
          return !this.is0(num) && this.isValid(num);
        }
        isOdd(num) {
          return (num & _1n2) === _1n2;
        }
        neg(num) {
          return mod(-num, this.ORDER);
        }
        eql(lhs, rhs) {
          return lhs === rhs;
        }
        sqr(num) {
          return mod(num * num, this.ORDER);
        }
        add(lhs, rhs) {
          return mod(lhs + rhs, this.ORDER);
        }
        sub(lhs, rhs) {
          return mod(lhs - rhs, this.ORDER);
        }
        mul(lhs, rhs) {
          return mod(lhs * rhs, this.ORDER);
        }
        pow(num, power) {
          return pow(num, power, this.ORDER);
        }
        div(lhs, rhs) {
          return mod(lhs * invert(rhs, this.ORDER), this.ORDER);
        }
        // Same as above, but doesn't normalize
        sqrN(num) {
          return num * num;
        }
        addN(lhs, rhs) {
          return lhs + rhs;
        }
        subN(lhs, rhs) {
          return lhs - rhs;
        }
        mulN(lhs, rhs) {
          return lhs * rhs;
        }
        inv(num) {
          return invert(num, this.ORDER);
        }
        sqrt(num) {
          let sqrt = FIELD_SQRT.get(this);
          if (!sqrt)
            FIELD_SQRT.set(this, sqrt = FpSqrt(this.ORDER));
          return sqrt(this, num);
        }
        toBytes(num) {
          return this.isLE ? numberToBytesLE(num, this.BYTES) : numberToBytesBE(num, this.BYTES);
        }
        fromBytes(bytes, skipValidation = false) {
          abytes2(bytes);
          abool2(skipValidation, "skipValidation");
          const { _lengths: allowedLengths, BYTES, isLE: isLE2, ORDER, _mod: modFromBytes } = this;
          if (allowedLengths) {
            if (bytes.length < 1 || !allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
              throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
            }
            const padded = new Uint8Array(BYTES);
            padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
            bytes = padded;
          }
          if (bytes.length !== BYTES)
            throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
          let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
          if (modFromBytes)
            scalar = mod(scalar, ORDER);
          if (!skipValidation) {
            if (!this.isValid(scalar))
              throw new Error("invalid field element: outside of range 0..ORDER");
          }
          return scalar;
        }
        // TODO: we don't need it here, move out to separate fn
        invertBatch(lst) {
          return FpInvertBatch(this, lst, true);
        }
        // We can't move this out because Fp6, Fp12 implement it
        // and it's unclear what to return in there.
        cmov(a, b, condition) {
          abool2(condition, "condition");
          return condition ? b : a;
        }
      };
    }
  });

  // node_modules/@noble/curves/abstract/curve.js
  function validatePointCons(Point) {
    const pc = Point;
    if (typeof pc !== "function")
      throw new TypeError('"Point" expected constructor, got type=' + typeof Point);
    afunction(pc.fromAffine, "Point.fromAffine");
    afunction(pc.fromBytes, "Point.fromBytes");
    afunction(pc.fromHex, "Point.fromHex");
    aobject2(pc.BASE, "Point.BASE");
    aobject2(pc.ZERO, "Point.ZERO");
    validateField(pc.Fp);
    validateField(pc.Fn);
  }
  function normalizeZ(c, points) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
    return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
  }
  function validateW(W, bits, min = 1) {
    anumber2(W, "windowSize");
    if (W < min || W > bits)
      throw new RangeError("invalid window size, expected [" + min + ".." + bits + "], got W=" + W);
  }
  function validateTableBytes(numPoints, fpBytes) {
    const bytes = numPoints * (4 * fpBytes + 128);
    if (bytes > TABLE_BYTES_MAX)
      throw new RangeError("invalid window size: table would need ~" + Math.ceil(bytes / 2 ** 20) + " MiB, max " + TABLE_BYTES_MAX / 2 ** 20 + " MiB");
  }
  function probeRandomBytes(randomBytes4, length) {
    if (randomBytes4 === void 0)
      return void 0;
    afunction(randomBytes4, "randomBytes");
    try {
      const probe = randomBytes4(length);
      if (!isBytes2(probe) || probe.length !== length)
        return void 0;
    } catch {
      return void 0;
    }
    return randomBytes4;
  }
  function validateMSMPoints(points, c) {
    aarray(points, "points");
    points.forEach((p, i) => {
      if (!(p instanceof c))
        throw new Error("invalid point at index " + i);
    });
  }
  function validateMSMScalars(scalars, field, maxScalar) {
    if (!Array.isArray(scalars))
      throw new Error("array of scalars expected");
    scalars.forEach((s, i) => {
      const ok = maxScalar === void 0 ? field.isValid(s) : isPosBig(s) && s < maxScalar;
      if (!ok)
        throw new Error("invalid scalar at index " + i);
    });
  }
  function getWindowSize(P) {
    return pointWindowSizes.get(P) || 1;
  }
  function oddMultiples(p, size) {
    const dbl = p.double();
    const t = [p];
    for (let j = 1; j < size; j++)
      t.push(t[j - 1].add(dbl));
    return t;
  }
  function wnafDigits(n, W) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const d = [];
    while (n > _0n3) {
      let w = 0;
      if (n & _1n3) {
        w = Number(n & mask);
        if (w >= half)
          w -= size;
        n -= BigInt(w);
      }
      d.push(w);
      n >>= _1n3;
    }
    return d;
  }
  function signedWindowDigits(n, W, windows) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const shiftBy = BigInt(W);
    const d = [];
    for (let w = 0; w < windows; w++) {
      let v = Number(n & mask);
      n >>= shiftBy;
      if (v > half) {
        v -= size;
        n += _1n3;
      }
      d.push(v);
    }
    if (n !== _0n3)
      throw new Error("invalid wnaf");
    return d;
  }
  function wnafWalk(zero, tables, digits) {
    let max = 0;
    for (const d of digits)
      max = Math.max(max, d.length);
    let acc = zero;
    for (let bit = max - 1; bit >= 0; bit--) {
      if (bit !== max - 1)
        acc = acc.double();
      for (let i = 0; i < digits.length; i++) {
        const w = digits[i][bit];
        if (w) {
          const item = tables[i][Math.abs(w) - 1 >> 1];
          acc = acc.add(w < 0 ? item.negate() : item);
        }
      }
    }
    return acc;
  }
  function mulAddUnsafe(c, points, scalars, allowOversized = false) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    abool2(allowOversized, "allowOversized");
    validateMSMScalars(scalars, c.Fn, allowOversized ? c.Fn.ORDER ** _4n2 : void 0);
    if (points.length !== scalars.length)
      throw new Error("arrays of points and scalars must have equal length");
    const tables = points.map((p) => oddMultiples(p, 4));
    const digits = scalars.map((n) => wnafDigits(n, 4));
    return wnafWalk(c.ZERO, tables, digits);
  }
  function createField(order, field, isLE2) {
    if (field) {
      if (field.ORDER !== order)
        throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
      validateField(field);
      return field;
    } else {
      return Field(order, { isLE: isLE2 });
    }
  }
  function createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
    if (type !== "weierstrass" && type !== "edwards")
      throw new Error('expected curve type "weierstrass" or "edwards"');
    if (FpFnLE === void 0)
      FpFnLE = type === "edwards";
    if (!CURVE || typeof CURVE !== "object")
      throw new Error(`expected valid ${type} CURVE object`);
    validateObject(curveOpts);
    const _b = type === "weierstrass" ? "b" : "d";
    const own = {};
    for (const p of ["p", "n", "h", "Gx", "Gy", "a", _b]) {
      const val = _getOwnOption(CURVE, p);
      if (val !== void 0)
        own[p] = val;
    }
    for (const p of ["p", "n", "h"]) {
      const val = own[p];
      if (!(isPosBig(val) && val !== _0n3))
        throw new Error(`CURVE.${p} must be positive bigint`);
    }
    const Fp = createField(own.p, _getOwnOption(curveOpts, "Fp"), FpFnLE);
    const Fn = createField(own.n, _getOwnOption(curveOpts, "Fn"), FpFnLE);
    for (const p of ["Gx", "Gy", "a", _b]) {
      if (!Fp.isValid(own[p]))
        throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
    }
    CURVE = Object.freeze({ ...CURVE, ...own });
    return { CURVE, Fp, Fn };
  }
  function createKeygen(randomSecretKey, getPublicKey) {
    return function keygen(seed) {
      const secretKey = randomSecretKey(seed);
      return { secretKey, publicKey: getPublicKey(secretKey) };
    };
  }
  var _0n3, _1n3, _4n2, BLIND_BYTES, BLIND_BITS, FW_WINDOW, TABLE_BYTES_MAX, pointWindowSizes, ScalarMultiplier;
  var init_curve = __esm({
    "node_modules/@noble/curves/abstract/curve.js"() {
      init_utils2();
      init_modular();
      _0n3 = /* @__PURE__ */ BigInt(0);
      _1n3 = /* @__PURE__ */ BigInt(1);
      _4n2 = /* @__PURE__ */ BigInt(4);
      BLIND_BYTES = 16;
      BLIND_BITS = 128;
      FW_WINDOW = 5;
      TABLE_BYTES_MAX = /* @__PURE__ */ (() => 2 ** 31)();
      pointWindowSizes = /* @__PURE__ */ new WeakMap();
      ScalarMultiplier = class {
        Point;
        BASE;
        ZERO;
        randomBytes;
        wnafPrecomputes = /* @__PURE__ */ new WeakMap();
        baseCanBeBlinded;
        bits;
        // Parametrized with a given Point class (not individual point)
        constructor(Point, randomBytes4) {
          validatePointCons(Point);
          this.randomBytes = probeRandomBytes(randomBytes4, BLIND_BYTES);
          this.Point = Point;
          this.BASE = Point.BASE;
          this.ZERO = Point.ZERO;
          this.bits = Point.Fn.BITS;
        }
        /**
         * Creates a signed fixed-window wNAF precomputation table: for every window w, the
         * multiples `[1..2^(W−1)]⋅2^(w⋅W)⋅P`, flattened. All doublings are baked into the table,
         * so cached multiplication is additions-only. `windows = ceil(bits/W) + 1`: the extra
         * window absorbs the final carry of signed-digit recoding.
         * For a 256-bit curve and W=6, the table is 44⋅32 = 1408 points.
         * @param point - Point instance
         * @param W - window size
         * @param bits - scalar bitlength the table must cover
         */
        buildWnafTable(point, W, bits) {
          const windows = Math.ceil(bits / W) + 1;
          const half = 2 ** (W - 1);
          const comp = [];
          let base = point;
          for (let w = 0; w < windows; w++) {
            let acc = base;
            for (let i = 0; i < half; i++) {
              comp.push(acc);
              acc = acc.add(base);
            }
            base = comp[comp.length - 1].double();
          }
          return { W, bits, windows, comp };
        }
        /**
         * Implements ec multiplication using precomputed signed fixed-window wNAF tables.
         * Constant-time: fixed window count with one table addition per window — zero digits feed
         * the fake accumulator — and no doublings; the lookup scans the whole window slice.
         * Scalar bounds are validated by the public entry points ({@link ScalarMultiplier.mulCT},
         * {@link ScalarMultiplier.mulCTBlinded}, {@link ScalarMultiplier.mulUnsafe});
         * signedWindowDigits throws if `n` exceeds the table.
         * @returns real and fake (for const-time) points
         */
        wnafCachedCT(precomputes, n) {
          const { W, windows, comp } = precomputes;
          const half = 2 ** (W - 1);
          const digits = signedWindowDigits(n, W, windows);
          let p = this.ZERO;
          let f = this.BASE;
          for (let w = 0; w < windows; w++) {
            const digit = digits[w];
            const start = w * half;
            const idx = Math.abs(digit) - 1;
            let sel = comp[start];
            for (let i = 1; i < half; i++)
              sel = i === idx ? comp[start + i] : sel;
            const neg = sel.negate();
            if (digit === 0)
              f = f.add(comp[start]);
            else
              p = p.add(digit < 0 ? neg : sel);
          }
          return { p, f };
        }
        // Cache key is point identity plus (W, bits); at most two entries exist per point (public-width
        // `Fn.BITS` and blinded `Fn.BITS + BLIND_BITS`). Callers must not reuse the same point with
        // incompatible `transform(...)` layouts and expect a separate cache entry.
        getWnafPrecomputes(W, point, bits, transform) {
          let entries = this.wnafPrecomputes.get(point);
          let comp = entries?.find((entry) => entry.W === W && entry.bits === bits);
          if (!comp) {
            comp = this.buildWnafTable(point, W, bits);
            if (typeof transform === "function")
              comp = { ...comp, comp: transform(comp.comp) };
            if (!entries) {
              entries = [];
              this.wnafPrecomputes.set(point, entries);
            }
            entries.push(comp);
          }
          return comp;
        }
        assertPoint(point) {
          if (!(point instanceof this.Point))
            throw new TypeError('"point" expected Point instance, got type=' + typeof point);
        }
        // Shared prologue of the constant-time entry points. Rejects scalar 0: in key/signature-style
        // callers a zero scalar means broken upstream plumbing, and concrete Points already reject it.
        // Uses inRange instead of Fn.isValidNot0: validateField() only certifies the arithmetic subset.
        validateMulInput(point, scalar) {
          this.assertPoint(point);
          if (!inRange(scalar, _1n3, this.Point.Fn.ORDER))
            throw new Error("invalid scalar");
        }
        // Constant-time dispatch shared by mulCT / mulCTBlinded. Un-precomputed points (W===1, e.g.
        // ECDH peer keys) skip building a throwaway cached table in favor of a small fixed-window
        // multiply. `n` must be < 2^bits.
        runCT(point, n, bits, transform) {
          const W = getWindowSize(point);
          if (W === 1)
            return this.fixedWindowCT(point, n, bits);
          return this.wnafCachedCT(this.getWnafPrecomputes(W, point, bits, transform), n);
        }
        mulCT(point, scalar, transform) {
          this.validateMulInput(point, scalar);
          return this.runCT(point, scalar, this.bits, transform);
        }
        mulCTBlinded(point, scalar, transform) {
          this.validateMulInput(point, scalar);
          if (this.randomBytes === void 0)
            throw new Error("randomBytes is required for scalar blinding");
          const bits = this.Point.Fn.BITS + BLIND_BITS;
          const blind = this.randomBytes(BLIND_BYTES);
          if (!isBytes2(blind) || blind.length !== BLIND_BYTES)
            throw new Error("randomBytes returned invalid byte array");
          blind[0] = blind[0] & 63 | 128;
          const n = scalar + bytesToNumberBE(blind) * this.Point.Fn.ORDER;
          return this.runCT(point, n, bits, transform);
        }
        /**
         * Constant-time multiplication `n*point` for an un-precomputed point, via a small fixed window.
         * A cached wNAF table only pays off when reused; a flat 2^FW_WINDOW table (`size-1` adds) is
         * far cheaper to build for a single use. The point-operation sequence is independent of `n`:
         * build the table, then per window exactly FW_WINDOW doublings, a data-oblivious scan over
         * every table entry, and one addition (adds the identity when the window digit is 0 — never
         * skipped).
         *
         * `n` must be `< 2^bits`. Assumes complete addition (adding the identity costs the same as any
         * add), which holds for the Weierstrass/Edwards point types used here. The table is left in
         * projective form (no normalizeZ): normalizing this small a table costs more than the
         * mixed-add savings it would buy for a single multiply.
         * @returns real point `p`; `f` duplicates it only to match {@link wnafCachedCT}'s return shape
         * (this path needs no fake accumulator — its op-count is already scalar-independent).
         */
        fixedWindowCT(point, n, bits) {
          const W = FW_WINDOW;
          const size = 1 << W;
          const mask = bitMask(W);
          const table = new Array(size);
          table[0] = this.ZERO;
          for (let i = 1; i < size; i++)
            table[i] = table[i - 1].add(point);
          const windows = Math.ceil(bits / W);
          let acc = this.ZERO;
          for (let window = windows - 1; window >= 0; window--) {
            if (window !== windows - 1)
              for (let d = 0; d < W; d++)
                acc = acc.double();
            const digit = Number(n >> BigInt(window * W) & mask);
            let sel = table[0];
            for (let i = 1; i < size; i++)
              sel = i === digit ? table[i] : sel;
            acc = acc.add(sel);
          }
          return { p: acc, f: acc };
        }
        shouldBlind(point, cofactor) {
          if (this.randomBytes === void 0)
            return false;
          if (cofactor === _1n3)
            return true;
          if (point !== this.BASE)
            return false;
          if (this.baseCanBeBlinded === void 0)
            this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
          return this.baseCanBeBlinded;
        }
        mulSecret(point, scalar, cofactor, transform) {
          return this.shouldBlind(point, cofactor) ? this.mulCTBlinded(point, scalar, transform) : this.mulCT(point, scalar, transform);
        }
        mulUnsafe(point, scalar, transform) {
          this.assertPoint(point);
          if (!isPosBig(scalar))
            throw new Error("invalid scalar");
          const W = getWindowSize(point);
          if (W === 1 || scalar >= this.Point.Fn.ORDER)
            return mulAddUnsafe(this.Point, [point], [scalar], true);
          const precomputes = this.getWnafPrecomputes(W, point, this.bits, transform);
          return this.wnafCachedCT(precomputes, scalar).p;
        }
        // Remembers the window size used for precomputed wNAF multiplication of the given point
        // and drops any previously built tables. Usually only the base point is precomputed.
        // W=1 resets the point to the un-precomputed (table-less) paths.
        // W is additionally capped so tables stay under ~2 GiB ({@link TABLE_BYTES_MAX}).
        setWindowSize(point, W) {
          this.assertPoint(point);
          validateW(W, this.bits);
          const windows = Math.ceil((this.bits + BLIND_BITS) / W) + 1;
          validateTableBytes(windows * 2 ** (W - 1), this.Point.Fp.BYTES);
          pointWindowSizes.set(point, W);
          this.wnafPrecomputes.delete(point);
        }
        // True when a window size is set: tables themselves are built lazily on first multiply.
        hasWindowSize(point) {
          return getWindowSize(point) !== 1;
        }
      };
    }
  });

  // node_modules/@noble/curves/abstract/edwards.js
  function isEdValidXY(Fp, CURVE, x, y) {
    const x2 = Fp.sqr(x);
    const y2 = Fp.sqr(y);
    const left = Fp.add(Fp.mul(CURVE.a, x2), y2);
    const right = Fp.add(Fp.ONE, Fp.mul(CURVE.d, Fp.mul(x2, y2)));
    return Fp.eql(left, right);
  }
  function edwards(params, extraOpts = {}) {
    validateObject(extraOpts, {}, { FpFnLE: "boolean" }, "extraOpts");
    const opts = extraOpts;
    const validated = createCurveFields("edwards", params, opts, _getOwnOption(opts, "FpFnLE"));
    const { Fp, Fn } = validated;
    let CURVE = validated.CURVE;
    const { h: cofactor } = CURVE;
    if (FpLegendre(Fp, CURVE.a) !== 1)
      throw new Error("edwards: CURVE.a must be a square in Fp for complete addition formulas");
    if (FpLegendre(Fp, CURVE.d) !== -1)
      throw new Error("edwards: CURVE.d must be a non-square in Fp for complete addition formulas");
    validateObject(opts, {}, { uvRatio: "function", randomBytes: "function" });
    const randomBytes4 = _getOwnOption(opts, "randomBytes") ?? randomBytes2;
    const uvRatioOpt = _getOwnOption(opts, "uvRatio");
    const MASK = _2n2 << BigInt(Fp.BYTES * 8) - _1n4;
    if (!Fp.isLE)
      throw new RangeError("edwards: Fp must be little-endian");
    if (Fp.ORDER >= MASK >> _1n4)
      throw new RangeError("edwards: Fp needs a spare top bit for the sign of x, use wider Fp");
    function isOdd(n) {
      if (!Fp.isOdd)
        throw new Error("Field does not have .isOdd()");
      return Fp.isOdd(n);
    }
    const uvRatio2 = uvRatioOpt === void 0 ? (u, v) => {
      try {
        return { isValid: true, value: Fp.sqrt(Fp.div(u, v)) };
      } catch (e) {
        return { isValid: false, value: _0n4 };
      }
    } : uvRatioOpt;
    if (!isEdValidXY(Fp, CURVE, CURVE.Gx, CURVE.Gy))
      throw new Error("bad curve params: generator point");
    const mulA = Fp.eql(CURVE.a, Fp.neg(Fp.ONE)) ? (x) => Fp.neg(x) : Fp.eql(CURVE.a, Fp.ONE) ? (x) => x : (x) => Fp.mul(CURVE.a, x);
    function acoord(title, n, banZero = false) {
      const min = banZero ? _1n4 : _0n4;
      aInRange("coordinate " + title, n, min, Fp.ORDER);
      return n;
    }
    function aedpoint(other) {
      if (!(other instanceof Point))
        throw new Error("EdwardsPoint expected");
    }
    class Point {
      static BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE, Fp.mul(CURVE.Gx, CURVE.Gy));
      static ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ONE, Fp.ZERO);
      static Fp = Fp;
      static Fn = Fn;
      X;
      Y;
      Z;
      T;
      constructor(X, Y, Z, T) {
        this.X = acoord("x", X);
        this.Y = acoord("y", Y);
        this.Z = acoord("z", Z, true);
        this.T = acoord("t", T);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      /**
       * Create one extended Edwards point from affine coordinates.
       * Does NOT validate that the point is on-curve or torsion-free.
       * Use `.assertValidity()` on adversarial inputs.
       */
      static fromAffine(p) {
        if (p instanceof Point)
          throw new Error("extended point not allowed");
        const { x, y } = p || {};
        acoord("x", x);
        acoord("y", y);
        return new Point(x, y, Fp.ONE, Fp.mul(x, y));
      }
      // Uses algo from RFC8032 5.1.3.
      static fromBytes(bytes, zip215 = false) {
        const len = Fp.BYTES;
        const { a, d } = CURVE;
        bytes = copyBytes(abytes2(bytes, len, "point"));
        abool2(zip215, "zip215");
        const normed = copyBytes(bytes);
        const lastByte = bytes[len - 1];
        normed[len - 1] = lastByte & ~128;
        const y = bytesToNumberLE(normed);
        const max = zip215 ? MASK : Fp.ORDER;
        aInRange("point.y", y, _0n4, max);
        const y2 = Fp.sqr(y);
        const u = Fp.sub(y2, Fp.ONE);
        const v = Fp.sub(Fp.mulN(d, y2), a);
        let { isValid, value: x } = uvRatio2(u, v);
        if (!isValid)
          throw new RangeError("bad point: invalid y coordinate");
        const isXOdd = isOdd(x);
        const isLastByteOdd = (lastByte & 128) !== 0;
        if (!zip215 && Fp.is0(x) && isLastByteOdd)
          throw new RangeError("bad point: x=0 and x_0=1");
        if (isLastByteOdd !== isXOdd)
          x = Fp.neg(x);
        return Point.fromAffine({ x, y: zip215 ? Fp.create(y) : y });
      }
      static fromHex(hex, zip215 = false) {
        return Point.fromBytes(hexToBytes2(hex), zip215);
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      precompute(windowSize = 6, isLazy = true) {
        abool2(isLazy, "isLazy");
        wnaf.setWindowSize(this, windowSize);
        if (!isLazy)
          this.multiply(_2n2);
        return this;
      }
      // Useful in fromAffine() - not for fromBytes(), which always created valid points.
      assertValidity() {
        const p = this;
        const { a, d } = CURVE;
        if (p.is0())
          throw new RangeError("bad point: ZERO");
        const { X, Y, Z, T } = p;
        const X2 = Fp.sqr(X);
        const Y2 = Fp.sqr(Y);
        const Z2 = Fp.sqr(Z);
        const Z4 = Fp.sqr(Z2);
        const aX2 = Fp.mul(X2, a);
        const left = Fp.mul(Fp.add(aX2, Y2), Z2);
        const right = Fp.add(Z4, Fp.mul(d, Fp.mul(X2, Y2)));
        if (!Fp.eql(left, right))
          throw new RangeError("bad point: equation left != right (1)");
        const XY = Fp.mul(X, Y);
        const ZT = Fp.mul(Z, T);
        if (!Fp.eql(XY, ZT))
          throw new RangeError("bad point: equation left != right (2)");
      }
      // Compare one point to another.
      equals(other) {
        aedpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        const X1Z2 = Fp.mul(X1, Z2);
        const X2Z1 = Fp.mul(X2, Z1);
        const Y1Z2 = Fp.mul(Y1, Z2);
        const Y2Z1 = Fp.mul(Y2, Z1);
        return Fp.eql(X1Z2, X2Z1) && Fp.eql(Y1Z2, Y2Z1);
      }
      is0() {
        return this.equals(Point.ZERO);
      }
      negate() {
        return new Point(Fp.neg(this.X), this.Y, this.Z, Fp.neg(this.T));
      }
      // Fast algo for doubling Extended Point.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
      // Cost: 4M + 4S + 1*a + 6add + 1*2.
      double() {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const A = Fp.sqr(X1);
        const B = Fp.sqr(Y1);
        const C = Fp.mul(Fp.sqr(Z1), _2n2);
        const D2 = mulA(A);
        const x1y1 = Fp.addN(X1, Y1);
        const E = Fp.sub(Fp.subN(Fp.sqr(x1y1), A), B);
        const G = Fp.addN(D2, B);
        const F3 = Fp.subN(G, C);
        const H = Fp.subN(D2, B);
        const X3 = Fp.mul(E, F3);
        const Y3 = Fp.mul(G, H);
        const T3 = Fp.mul(E, H);
        const Z3 = Fp.mul(F3, G);
        return new Point(X3, Y3, Z3, T3);
      }
      // Fast algo for adding 2 Extended Points.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
      // Cost: 9M + 1*a + 1*d + 7add.
      add(other) {
        aedpoint(other);
        const { d } = CURVE;
        const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
        const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
        const A = Fp.mul(X1, X2);
        const B = Fp.mul(Y1, Y2);
        const C = Fp.mul(Fp.mulN(T1, d), T2);
        const D2 = Fp.mul(Z1, Z2);
        const E = Fp.sub(Fp.subN(Fp.mulN(Fp.addN(X1, Y1), Fp.addN(X2, Y2)), A), B);
        const F3 = Fp.subN(D2, C);
        const G = Fp.addN(D2, C);
        const H = Fp.sub(B, mulA(A));
        const X3 = Fp.mul(E, F3);
        const Y3 = Fp.mul(G, H);
        const T3 = Fp.mul(E, H);
        const Z3 = Fp.mul(F3, G);
        return new Point(X3, Y3, Z3, T3);
      }
      subtract(other) {
        aedpoint(other);
        return this.add(other.negate());
      }
      // Constant-time multiplication.
      multiply(scalar) {
        if (!Fn.isValidNot0(scalar))
          throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");
        const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
        return normalize([p, f])[0];
      }
      // Non-constant-time multiplication. Uses double-and-add algorithm.
      // It's faster, but should only be used when you don't care about
      // an exposed private key e.g. sig verification.
      // Keeps the same subgroup-scalar contract: 0 is allowed for public-scalar callers, but
      // n and larger values are rejected instead of being reduced mod n to the identity point.
      multiplyUnsafe(scalar) {
        if (!Fn.isValid(scalar))
          throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");
        if (scalar === _0n4)
          return Point.ZERO;
        if (this.is0() || scalar === _1n4)
          return this;
        return wnaf.mulUnsafe(this, scalar, normalize);
      }
      // Checks if point is of small order.
      // If you add something to small order point, you will have "dirty"
      // point with torsion component.
      // Clears cofactor and checks if the result is 0.
      isSmallOrder() {
        return this.clearCofactor().is0();
      }
      // Multiplies point by curve order and checks if the result is 0.
      // Returns `false` is the point is dirty.
      isTorsionFree() {
        return wnaf.mulUnsafe(this, CURVE.n).is0();
      }
      // Converts Extended point to default (x, y) coordinates.
      // Can accept precomputed Z^-1 - for example, from invertBatch.
      toAffine(invertedZ) {
        const p = this;
        let iz = invertedZ;
        if (iz != null && typeof iz !== "bigint")
          throw new TypeError('"invertedZ" expected bigint, got type=' + typeof iz);
        const { X, Y, Z } = p;
        const is0 = p.is0();
        if (iz == null)
          iz = is0 ? Fp.create(_8n2) : Fp.inv(Z);
        const x = Fp.mul(X, iz);
        const y = Fp.mul(Y, iz);
        const zz = Fp.mul(Z, iz);
        if (is0)
          return { x: Fp.ZERO, y: Fp.ONE };
        if (!Fp.eql(zz, Fp.ONE))
          throw new Error("invZ was invalid");
        return { x, y };
      }
      clearCofactor() {
        if (cofactor === _1n4)
          return this;
        if (cofactor === _2n2)
          return this.double();
        if (cofactor === _4n3)
          return this.double().double();
        if (cofactor === _8n2)
          return this.double().double().double();
        return this.multiplyUnsafe(cofactor);
      }
      toBytes() {
        const { x, y } = this.toAffine();
        const bytes = Fp.toBytes(y);
        bytes[bytes.length - 1] |= isOdd(x) ? 128 : 0;
        return bytes;
      }
      toHex() {
        return bytesToHex2(this.toBytes());
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
    }
    const normalize = (points) => normalizeZ(Point, points);
    const wnaf = new ScalarMultiplier(Point, randomBytes4);
    if (wnaf.bits >= 6)
      Point.BASE.precompute(6);
    Object.freeze(Point.prototype);
    Object.freeze(Point);
    return Point;
  }
  var _0n4, _1n4, _2n2, _4n3, _8n2;
  var init_edwards = __esm({
    "node_modules/@noble/curves/abstract/edwards.js"() {
      init_utils2();
      init_curve();
      init_modular();
      _0n4 = /* @__PURE__ */ BigInt(0);
      _1n4 = /* @__PURE__ */ BigInt(1);
      _2n2 = /* @__PURE__ */ BigInt(2);
      _4n3 = /* @__PURE__ */ BigInt(4);
      _8n2 = /* @__PURE__ */ BigInt(8);
    }
  });

  // node_modules/@noble/curves/abstract/montgomery.js
  function cmask(P, swap) {
    return P + swap - (swap >> _1n5 << _1n5);
  }
  function cswap(P) {
    const offset = BigInt(6) * P;
    return (mask, x_2, x_3) => {
      const sum = x_2 + x_3;
      const d = offset + x_3 - x_2;
      const a = (d * mask + x_2) % P;
      return { x_2: a, x_3: sum - a };
    };
  }
  function validateOpts(curve) {
    validateObject(curve, {
      P: "bigint",
      type: "string",
      adjustScalarBytes: "function",
      powPminus2: "function"
    }, {
      randomBytes: "function",
      scalarMultBase: "function"
    });
    const c = curve;
    return Object.freeze({
      ...c,
      P: c.P,
      type: c.type,
      adjustScalarBytes: c.adjustScalarBytes,
      powPminus2: c.powPminus2,
      randomBytes: _getOwnOption(c, "randomBytes"),
      scalarMultBase: _getOwnOption(c, "scalarMultBase")
    });
  }
  function montgomery(curveDef) {
    const CURVE = validateOpts(curveDef);
    const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
    const mulBaseHook = CURVE.scalarMultBase;
    const is25519 = type === "x25519";
    if (!is25519 && type !== "x448")
      throw new Error("invalid type");
    const randomBytes_ = rand === void 0 ? randomBytes2 : rand;
    const montgomeryBits = is25519 ? 255 : 448;
    const swap = cswap(P);
    const fieldLen = is25519 ? 32 : 56;
    const Gu = is25519 ? BigInt(9) : BigInt(5);
    const a24 = is25519 ? BigInt(121665) : BigInt(39081);
    const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
    const maxAdded = is25519 ? BigInt(8) * (_2n3 ** BigInt(251) - _1n5) : BigInt(4) * (_2n3 ** BigInt(445) - _1n5);
    const maxScalar = minScalar + maxAdded + _1n5;
    const modP = (n) => mod(n, P);
    const GuBytes = encodeU(Gu);
    function encodeU(u) {
      return numberToBytesLE(modP(u), fieldLen);
    }
    function decodeU(u) {
      const _u = copyBytes(abytes2(u, fieldLen, "uCoordinate"));
      if (is25519)
        _u[31] &= 127;
      return modP(bytesToNumberLE(_u));
    }
    function decodeScalar(scalar) {
      return bytesToNumberLE(adjustScalarBytes2(copyBytes(abytes2(scalar, fieldLen, "scalar"))));
    }
    const lowOrderU = new Set(is25519 ? [
      _0n5,
      _1n5,
      P - _1n5,
      BigInt("325606250916557431795983626356110631294008115727848805560023387167927233504"),
      BigInt("39382357235489614581723060781553021112529911719440698176882885853963445705823")
    ] : [_0n5, _1n5, P - _1n5]);
    function scalarMult(scalar, u) {
      const pointU = decodeU(u);
      if (lowOrderU.has(pointU))
        throw new Error("invalid private or public key received");
      const pu = montgomeryLadder(pointU, decodeScalar(scalar));
      if (pu === _0n5)
        throw new Error("invalid private or public key received");
      return encodeU(pu);
    }
    function scalarMultBase(scalar) {
      if (mulBaseHook === void 0)
        return scalarMult(scalar, GuBytes);
      const k = decodeScalar(scalar);
      aInRange("scalar", k, minScalar, maxScalar);
      const pu = modP(mulBaseHook(k));
      if (pu === _0n5)
        throw new Error("invalid private or public key received");
      return encodeU(pu);
    }
    const getPublicKey = scalarMultBase;
    const getSharedSecret = scalarMult;
    function montgomeryLadder(u, scalar) {
      aInRange("u", u, _0n5, P);
      aInRange("scalar", scalar, minScalar, maxScalar);
      const k = scalar;
      const x_1 = P + u;
      let x_2 = _1n5;
      let z_2 = _0n5;
      let x_3 = u;
      let z_3 = _1n5;
      const kx = k ^ k >> _1n5;
      for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
        const mask2 = cmask(P, kx >> t);
        ({ x_2, x_3 } = swap(mask2, x_2, x_3));
        ({ x_2: z_2, x_3: z_3 } = swap(mask2, z_2, z_3));
        const A = x_2 + z_2;
        const AA = modP(A * A);
        const B = x_2 - z_2;
        const BB = modP(B * B);
        const E = AA - BB;
        const C = x_3 + z_3;
        const D2 = x_3 - z_3;
        const DA = modP(D2 * A);
        const CB = modP(C * B);
        const dacb = DA + CB;
        const da_cb = DA - CB;
        x_3 = modP(dacb * dacb);
        z_3 = modP(x_1 * modP(da_cb * da_cb));
        x_2 = modP(AA * BB);
        z_2 = modP(E * (AA + modP(a24 * E)));
      }
      const mask = cmask(P, k);
      ({ x_2, x_3 } = swap(mask, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = swap(mask, z_2, z_3));
      const z2 = powPminus2(z_2);
      return modP(x_2 * z2);
    }
    const lengths = {
      secretKey: fieldLen,
      publicKey: fieldLen,
      seed: fieldLen
    };
    const randomSecretKey = (seed) => {
      seed = seed === void 0 ? randomBytes_(fieldLen) : seed;
      abytes2(seed, lengths.seed, "seed");
      return seed;
    };
    const utils = { randomSecretKey };
    Object.freeze(lengths);
    Object.freeze(utils);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey),
      getSharedSecret,
      getPublicKey,
      scalarMult,
      scalarMultBase,
      utils,
      GuBytes: GuBytes.slice(),
      lengths
    });
  }
  var _0n5, _1n5, _2n3;
  var init_montgomery = __esm({
    "node_modules/@noble/curves/abstract/montgomery.js"() {
      init_utils2();
      init_curve();
      init_modular();
      _0n5 = /* @__PURE__ */ BigInt(0);
      _1n5 = /* @__PURE__ */ BigInt(1);
      _2n3 = /* @__PURE__ */ BigInt(2);
    }
  });

  // node_modules/@noble/hashes/hmac.js
  var _HMAC, hmac;
  var init_hmac = __esm({
    "node_modules/@noble/hashes/hmac.js"() {
      init_utils();
      _HMAC = class {
        oHash;
        iHash;
        blockLen;
        outputLen;
        canXOF = false;
        finished = false;
        destroyed = false;
        constructor(hash, key) {
          ahash(hash);
          abytes(key, void 0, "key");
          this.iHash = hash.create();
          if (typeof this.iHash.update !== "function")
            throw new Error("expected Hash instance");
          this.blockLen = this.iHash.blockLen;
          this.outputLen = this.iHash.outputLen;
          const blockLen = this.blockLen;
          const pad = new Uint8Array(blockLen);
          let hashedKey;
          let oHash;
          try {
            if (key.length > blockLen) {
              const keyHash = hash.create();
              try {
                hashedKey = new Uint8Array(_checkOutputLength(keyHash.outputLen));
                keyHash.update(key).digestInto(hashedKey);
              } finally {
                keyHash.destroy();
              }
            }
            pad.set(hashedKey ?? key);
            for (let i = 0; i < pad.length; i++)
              pad[i] ^= 54;
            this.iHash.update(pad);
            this.oHash = oHash = hash.create();
            for (let i = 0; i < pad.length; i++)
              pad[i] ^= 54 ^ 92;
            oHash.update(pad);
          } catch (error) {
            this.iHash.destroy();
            oHash?.destroy();
            throw error;
          } finally {
            clean(pad);
            if (hashedKey)
              clean(hashedKey);
          }
        }
        update(buf) {
          aexists(this);
          this.iHash.update(buf);
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          this.finished = true;
          const buf = out.subarray(0, this.outputLen);
          this.iHash.digestInto(buf);
          this.oHash.update(buf);
          this.oHash.digestInto(buf);
          this.destroy();
        }
        digest() {
          aexists(this);
          return _digestOutput(this);
        }
        _cloneInto(to) {
          const existing = to;
          to ||= Object.create(Object.getPrototypeOf(this), {});
          const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
          to = to;
          to.finished = finished;
          to.destroyed = destroyed;
          to.blockLen = blockLen;
          to.outputLen = outputLen;
          to.canXOF = canXOF;
          to.oHash = oHash._cloneInto(existing?.oHash);
          to.iHash = iHash._cloneInto(existing?.iHash);
          return to;
        }
        clone() {
          return this._cloneInto();
        }
        destroy() {
          this.destroyed = true;
          this.oHash.destroy();
          this.iHash.destroy();
        }
      };
      hmac = /* @__PURE__ */ (() => {
        const hmac_ = ((hash, key, message) => _hashOnce(new _HMAC(hash, key), message));
        hmac_.create = (hash, key) => new _HMAC(hash, key);
        return hmac_;
      })();
    }
  });

  // node_modules/@noble/curves/abstract/der.js
  var _0n6, DERErr, _DER, DER;
  var init_der = __esm({
    "node_modules/@noble/curves/abstract/der.js"() {
      init_utils2();
      _0n6 = /* @__PURE__ */ BigInt(0);
      DERErr = class extends Error {
        constructor(m = "") {
          super(m);
        }
      };
      _DER = {
        // asn.1 DER encoding utils
        Err: DERErr,
        // Basic building block is TLV (Tag-Length-Value)
        _tlv: {
          encode: (tag, data) => {
            const { Err: E } = _DER;
            asafenumber(tag, "tag");
            if (tag < 0 || tag > 255)
              throw new E("tlv.encode: wrong tag");
            astring(data, "data");
            if (data.length & 1)
              throw new E("tlv.encode: unpadded data");
            const dataLen = data.length / 2;
            const len = numberToHexUnpadded(dataLen);
            if (len.length / 2 & 128)
              throw new E("tlv.encode: long form length too big");
            const lenLen = dataLen > 127 ? numberToHexUnpadded(len.length / 2 | 128) : "";
            const t = numberToHexUnpadded(tag);
            return t + lenLen + len + data;
          },
          // v - value, l - left bytes (unparsed)
          decode(tag, data) {
            const { Err: E } = _DER;
            data = abytes2(data, void 0, "DER data");
            let pos = 0;
            if (tag < 0 || tag > 255)
              throw new E("tlv.decode: wrong tag");
            if (data.length < 2 || data[pos++] !== tag)
              throw new E("tlv.decode: wrong tlv");
            const first = data[pos++];
            const isLong = !!(first & 128);
            let length = 0;
            if (!isLong)
              length = first;
            else {
              const lenLen = first & 127;
              if (!lenLen)
                throw new E("tlv.decode(long): indefinite length not supported");
              if (lenLen > 4)
                throw new E("tlv.decode(long): byte length is too big");
              const lengthBytes = data.subarray(pos, pos + lenLen);
              if (lengthBytes.length !== lenLen)
                throw new E("tlv.decode: length bytes not complete");
              if (lengthBytes[0] === 0)
                throw new E("tlv.decode(long): zero leftmost byte");
              for (const b of lengthBytes)
                length = length << 8 | b;
              pos += lenLen;
              if (length < 128)
                throw new E("tlv.decode(long): not minimal encoding");
            }
            const v = data.subarray(pos, pos + length);
            if (v.length !== length)
              throw new E("tlv.decode: wrong value length");
            return { v, l: data.subarray(pos + length) };
          }
        },
        // https://crypto.stackexchange.com/a/57734 Leftmost bit of first byte is 'negative' flag,
        // since we always use positive integers here. It must always be empty:
        // - add zero byte if exists
        // - if next byte doesn't have a flag, leading zero is not allowed (minimal encoding)
        _int: {
          encode(num) {
            const { Err: E } = _DER;
            abignumber(num);
            if (num < _0n6)
              throw new E("integer: negative integers are not allowed");
            let hex = numberToHexUnpadded(num);
            if (Number.parseInt(hex[0], 16) & 8)
              hex = "00" + hex;
            if (hex.length & 1)
              throw new E("unexpected DER parsing assertion: unpadded hex");
            return hex;
          },
          decode(data) {
            const { Err: E } = _DER;
            if (data.length < 1)
              throw new E("invalid signature integer: empty");
            if (data[0] & 128)
              throw new E("invalid signature integer: negative");
            if (data.length > 1 && data[0] === 0 && !(data[1] & 128))
              throw new E("invalid signature integer: unnecessary leading zero");
            return bytesToNumberBE(data);
          }
        },
        toSig(bytes, maxScalarBytes) {
          const { Err: E, _int: int, _tlv: tlv } = _DER;
          if (maxScalarBytes !== void 0) {
            anumber2(maxScalarBytes, "maxScalarBytes");
            if (maxScalarBytes < 1)
              throw new E("invalid signature: maxScalarBytes must be positive");
          }
          const data = abytes2(bytes, void 0, "signature");
          const { v: seqBytes, l: seqLeftBytes } = tlv.decode(48, data);
          if (seqLeftBytes.length)
            throw new E("invalid signature: left bytes after parsing");
          const { v: rBytes, l: rLeftBytes } = tlv.decode(2, seqBytes);
          const { v: sBytes, l: sLeftBytes } = tlv.decode(2, rLeftBytes);
          if (sLeftBytes.length)
            throw new E("invalid signature: left bytes after parsing");
          if (maxScalarBytes !== void 0 && (rBytes.length > maxScalarBytes || sBytes.length > maxScalarBytes))
            throw new E("invalid signature: integer too large");
          return { r: int.decode(rBytes), s: int.decode(sBytes) };
        },
        hexFromSig(sig) {
          const { _tlv: tlv, _int: int } = _DER;
          validateObject(sig, { r: "bigint", s: "bigint" }, {}, "sig");
          const rs = tlv.encode(2, int.encode(sig.r));
          const ss = tlv.encode(2, int.encode(sig.s));
          const seq = rs + ss;
          return tlv.encode(48, seq);
        }
      };
      DER = /* @__PURE__ */ (() => {
        Object.freeze(_DER._tlv);
        Object.freeze(_DER._int);
        return Object.freeze(_DER);
      })();
    }
  });

  // node_modules/@noble/curves/abstract/weierstrass.js
  function _splitEndoScalar(k, basis, n) {
    aInRange("scalar", k, _0n7, n);
    const [[a1, b1], [a2, b2]] = basis;
    const c1 = divNearest(b2 * k, n);
    const c2 = divNearest(-b1 * k, n);
    let k1 = k - c1 * a1 - c2 * a2;
    let k2 = -c1 * b1 - c2 * b2;
    const k1neg = k1 < _0n7;
    const k2neg = k2 < _0n7;
    if (k1neg)
      k1 = -k1;
    if (k2neg)
      k2 = -k2;
    const MAX_NUM = bitMask(Math.ceil(bitLen(n) / 2)) + _1n6;
    if (k1 < _0n7 || k1 >= MAX_NUM || k2 < _0n7 || k2 >= MAX_NUM) {
      throw new Error("splitScalar (endomorphism): failed for k");
    }
    return { k1neg, k1, k2neg, k2 };
  }
  function validateSigFormat(format) {
    if (typeof format !== "string")
      throw new TypeError("Signature format must be a string, got type=" + typeof format);
    if (!["compact", "recovered", "der"].includes(format))
      throw new RangeError('Signature format must be "compact", "recovered", or "der"');
    return format;
  }
  function validateSigOpts(opts, def) {
    validateObject(opts);
    const optsn = {};
    for (let optName of Object.keys(def)) {
      const value = _getOwnOption(opts, optName);
      optsn[optName] = value === void 0 ? def[optName] : value;
    }
    abool2(optsn.lowS, "lowS");
    abool2(optsn.prehash, "prehash");
    if (optsn.format !== void 0)
      validateSigFormat(optsn.format);
    return optsn;
  }
  function weierstrass(params, extraOpts = {}) {
    const validated = createCurveFields("weierstrass", params, extraOpts);
    const Fp = validated.Fp;
    const Fn = validated.Fn;
    let CURVE = validated.CURVE;
    const { h: cofactor, n: CURVE_ORDER } = CURVE;
    validateObject(extraOpts, {}, {
      allowInfinityPoint: "boolean",
      clearCofactor: "function",
      isTorsionFree: "function",
      fromBytes: "function",
      toBytes: "function",
      endo: "object",
      randomBytes: "function"
    });
    const endoOpts = _getOwnOption(extraOpts, "endo");
    const allowInfinityPoint = _getOwnOption(extraOpts, "allowInfinityPoint");
    const clearCofactor = _getOwnOption(extraOpts, "clearCofactor");
    const isTorsionFree = _getOwnOption(extraOpts, "isTorsionFree");
    const fromBytes = _getOwnOption(extraOpts, "fromBytes");
    const toBytes = _getOwnOption(extraOpts, "toBytes");
    const randomBytes4 = _getOwnOption(extraOpts, "randomBytes") ?? randomBytes2;
    let endo;
    if (endoOpts) {
      const beta = _getOwnOption(endoOpts, "beta");
      const basises = _getOwnOption(endoOpts, "basises");
      if (!Fp.is0(CURVE.a) || typeof beta !== "bigint" || !Array.isArray(basises)) {
        throw new Error('invalid endo: expected "beta": bigint and "basises": array');
      }
      endo = { beta, basises: basises.map((basis) => [...basis]) };
    }
    const lengths = getWLengths(Fp, Fn);
    function assertCompressionIsSupported() {
      if (!Fp.isOdd)
        throw new Error("compression is not supported: Field does not have .isOdd()");
    }
    function pointToBytes(_c, point, isCompressed) {
      if (point.is0()) {
        if (!allowInfinityPoint)
          throw new RangeError("bad point: ZERO");
        return Uint8Array.of(0);
      }
      const { x, y } = point.toAffine();
      const bx = Fp.toBytes(x);
      abool2(isCompressed, "isCompressed");
      if (isCompressed) {
        assertCompressionIsSupported();
        const hasEvenY = !Fp.isOdd(y);
        return concatBytes2(pprefix(hasEvenY), bx);
      } else {
        return concatBytes2(Uint8Array.of(4), bx, Fp.toBytes(y));
      }
    }
    function pointFromBytes(bytes) {
      abytes2(bytes, void 0, "Point");
      const { publicKey: comp, publicKeyUncompressed: uncomp } = lengths;
      const length = bytes.length;
      const head = bytes[0];
      const tail = bytes.subarray(1);
      if (allowInfinityPoint && length === 1 && head === 0)
        return { x: Fp.ZERO, y: Fp.ZERO };
      if (length === comp && (head === 2 || head === 3)) {
        const x = Fp.fromBytes(tail);
        if (!Fp.isValid(x))
          throw new RangeError("bad point: is not on curve, wrong x");
        const y2 = weierstrassEquation(x);
        let y;
        try {
          y = Fp.sqrt(y2);
        } catch (sqrtError) {
          const err = sqrtError instanceof Error ? ": " + sqrtError.message : "";
          throw new RangeError("bad point: is not on curve, sqrt error" + err);
        }
        if (Fp.is0(y))
          throw new RangeError("bad point: y=0");
        assertCompressionIsSupported();
        const evenY = Fp.isOdd(y);
        const evenH = (head & 1) === 1;
        if (evenH !== evenY)
          y = Fp.neg(y);
        return { x, y };
      } else if (length === uncomp && head === 4) {
        const L = Fp.BYTES;
        const x = Fp.fromBytes(tail.subarray(0, L));
        const y = Fp.fromBytes(tail.subarray(L, L * 2));
        if (!isValidXY(x, y))
          throw new RangeError("bad point: is not on curve");
        if (Fp.is0(y))
          throw new RangeError("bad point: y=0");
        return { x, y };
      } else {
        throw new RangeError(`bad point: got length ${length}, expected compressed=${comp} or uncompressed=${uncomp}`);
      }
    }
    const encodePoint = toBytes === void 0 ? pointToBytes : toBytes;
    const decodePoint = fromBytes === void 0 ? pointFromBytes : fromBytes;
    const b3 = Fp.mul(CURVE.b, _3n2);
    const mulA = Fp.is0(CURVE.a) ? (_) => Fp.ZERO : (x) => Fp.mul(CURVE.a, x);
    const isAm3 = Fp.eql(CURVE.a, Fp.neg(Fp.mul(Fp.ONE, _3n2)));
    const B = CURVE.b;
    function weierstrassEquation(x) {
      const x2 = Fp.sqr(x);
      const x3 = Fp.mul(x2, x);
      return Fp.add(Fp.add(x3, Fp.mul(x, CURVE.a)), CURVE.b);
    }
    function isValidXY(x, y) {
      const left = Fp.sqr(y);
      const right = weierstrassEquation(x);
      return Fp.eql(left, right);
    }
    if (!isValidXY(CURVE.Gx, CURVE.Gy))
      throw new Error("bad curve params: generator point");
    const _4a3 = Fp.mul(Fp.pow(CURVE.a, _3n2), _4n4);
    const _27b2 = Fp.mul(Fp.sqr(CURVE.b), BigInt(27));
    if (Fp.is0(Fp.add(_4a3, _27b2)))
      throw new Error("bad curve params: a or b");
    function acoord(title, n, banZero = false) {
      if (!Fp.isValid(n) || banZero && Fp.is0(n))
        throw new RangeError(`bad point coordinate ${title}`);
      return typeof n === "object" && n !== null ? Fp.create(n) : n;
    }
    function aprjpoint(other) {
      if (!(other instanceof Point))
        throw new Error("Weierstrass Point expected");
    }
    function splitEndoScalarN(k) {
      if (!endo || !endo.basises)
        throw new Error("no endo");
      return _splitEndoScalar(k, endo.basises, Fn.ORDER);
    }
    function pushWnafPair(points, scalars, p, k) {
      if (!Fn.isValid(k))
        throw new RangeError("invalid scalar: out of range");
      if (endo) {
        const { k1neg, k1, k2neg, k2 } = splitEndoScalarN(k);
        const psi = new Point(Fp.mul(p.X, endo.beta), p.Y, p.Z);
        points.push(k1neg ? p.negate() : p, k2neg ? psi.negate() : psi);
        scalars.push(k1, k2);
      } else {
        points.push(p);
        scalars.push(k);
      }
    }
    const validityCache = /* @__PURE__ */ new WeakSet();
    class Point {
      static BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE);
      static ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ZERO);
      static Fp = Fp;
      static Fn = Fn;
      X;
      Y;
      Z;
      /** Does NOT validate if the point is valid. Use `.assertValidity()`. */
      constructor(X, Y, Z) {
        this.X = acoord("x", X);
        this.Y = acoord("y", Y, true);
        this.Z = acoord("z", Z);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      /** Does NOT validate if the point is valid. Use `.assertValidity()`. */
      static fromAffine(p) {
        const { x, y } = p || {};
        if (!p || !Fp.isValid(x) || !Fp.isValid(y))
          throw new Error("invalid affine point");
        if (p instanceof Point)
          throw new Error("projective point not allowed");
        if (Fp.is0(x) && Fp.is0(y))
          return Point.ZERO;
        return new Point(x, y, Fp.ONE);
      }
      static fromBytes(bytes) {
        const P = Point.fromAffine(decodePoint(abytes2(bytes, void 0, "point")));
        P.assertValidity();
        return P;
      }
      static fromHex(hex) {
        return Point.fromBytes(hexToBytes2(hex));
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      /**
       * @param isLazy - true will defer table computation until the first multiplication
       */
      precompute(windowSize = 6, isLazy = true) {
        abool2(isLazy, "isLazy");
        wnaf.setWindowSize(this, windowSize);
        if (!isLazy)
          this.multiply(_3n2);
        return this;
      }
      // TODO: return `this`
      /** A point on curve is valid if it conforms to equation. */
      assertValidity() {
        const p = this;
        if (p.is0()) {
          if (allowInfinityPoint && Fp.is0(p.X) && Fp.is0(p.Z))
            return;
          throw new RangeError("bad point: ZERO");
        }
        if (validityCache.has(p))
          return;
        const { X, Y, Z } = p;
        const Z2 = Fp.sqr(Z);
        const left = Fp.mul(Fp.sqr(Y), Z);
        const X3 = Fp.mul(Fp.sqr(X), X);
        const right = Fp.add(Fp.add(X3, mulA(Fp.mul(X, Z2))), Fp.mul(CURVE.b, Fp.mul(Z2, Z)));
        if (!Fp.eql(left, right))
          throw new RangeError("bad point: equation left != right");
        if (!p.isTorsionFree())
          throw new RangeError("bad point: not in prime-order subgroup");
        validityCache.add(p);
      }
      hasEvenY() {
        const { y } = this.toAffine();
        if (!Fp.isOdd)
          throw new Error("Field doesn't support isOdd");
        return !Fp.isOdd(y);
      }
      /** Compare one point to another. */
      equals(other) {
        aprjpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        const U1 = Fp.eql(Fp.mul(X1, Z2), Fp.mul(X2, Z1));
        const U2 = Fp.eql(Fp.mul(Y1, Z2), Fp.mul(Y2, Z1));
        return U1 && U2;
      }
      /** Flips point to one corresponding to (x, -y) in Affine coordinates. */
      negate() {
        return new Point(this.X, Fp.neg(this.Y), this.Z);
      }
      // Renes-Costello-Batina exception-free doubling formula.
      // There is 30% faster Jacobian formula, but it is not complete.
      // https://eprint.iacr.org/2015/1060, algorithm 3
      // Cost: 8M + 3S + 3*a + 2*b3 + 15add.
      double() {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        if (isAm3) {
          let t02 = Fp.sqr(X1), t12 = Fp.sqr(Y1), t22 = Fp.sqr(Z1);
          let t32 = Fp.mul(X1, Y1);
          t32 = Fp.addN(t32, t32);
          let Z32 = Fp.mul(X1, Z1);
          Z32 = Fp.addN(Z32, Z32);
          let Y32 = Fp.mul(B, t22);
          Y32 = Fp.subN(Y32, Z32);
          let X32 = Fp.addN(Y32, Y32);
          Y32 = Fp.addN(X32, Y32);
          X32 = Fp.subN(t12, Y32);
          Y32 = Fp.addN(t12, Y32);
          Y32 = Fp.mul(X32, Y32);
          X32 = Fp.mul(X32, t32);
          t32 = Fp.addN(t22, t22);
          t22 = Fp.addN(t22, t32);
          Z32 = Fp.mul(B, Z32);
          Z32 = Fp.subN(Z32, t22);
          Z32 = Fp.subN(Z32, t02);
          t32 = Fp.addN(Z32, Z32);
          Z32 = Fp.addN(Z32, t32);
          t32 = Fp.addN(t02, t02);
          t02 = Fp.addN(t32, t02);
          t02 = Fp.subN(t02, t22);
          t02 = Fp.mul(t02, Z32);
          Y32 = Fp.add(Y32, t02);
          t02 = Fp.mul(Y1, Z1);
          t02 = Fp.addN(t02, t02);
          Z32 = Fp.mul(t02, Z32);
          X32 = Fp.sub(X32, Z32);
          Z32 = Fp.mul(t02, t12);
          Z32 = Fp.add(Z32, Z32);
          Z32 = Fp.add(Z32, Z32);
          return new Point(X32, Y32, Z32);
        }
        let X3 = Fp.ZERO, Y3 = Fp.ZERO, Z3 = Fp.ZERO;
        let t0 = Fp.mul(X1, X1);
        let t1 = Fp.mul(Y1, Y1);
        let t2 = Fp.mul(Z1, Z1);
        let t3 = Fp.mul(X1, Y1);
        t3 = Fp.add(t3, t3);
        Z3 = Fp.mul(X1, Z1);
        Z3 = Fp.add(Z3, Z3);
        X3 = mulA(Z3);
        Y3 = Fp.mul(b3, t2);
        Y3 = Fp.add(X3, Y3);
        X3 = Fp.sub(t1, Y3);
        Y3 = Fp.add(t1, Y3);
        Y3 = Fp.mul(X3, Y3);
        X3 = Fp.mul(t3, X3);
        Z3 = Fp.mul(b3, Z3);
        t2 = mulA(t2);
        t3 = Fp.sub(t0, t2);
        t3 = mulA(t3);
        t3 = Fp.add(t3, Z3);
        Z3 = Fp.add(t0, t0);
        t0 = Fp.add(Z3, t0);
        t0 = Fp.add(t0, t2);
        t0 = Fp.mul(t0, t3);
        Y3 = Fp.add(Y3, t0);
        t2 = Fp.mul(Y1, Z1);
        t2 = Fp.add(t2, t2);
        t0 = Fp.mul(t2, t3);
        X3 = Fp.sub(X3, t0);
        Z3 = Fp.mul(t2, t1);
        Z3 = Fp.add(Z3, Z3);
        Z3 = Fp.add(Z3, Z3);
        return new Point(X3, Y3, Z3);
      }
      // Renes-Costello-Batina exception-free addition formula.
      // There is 30% faster Jacobian formula, but it is not complete.
      // https://eprint.iacr.org/2015/1060, algorithm 1
      // Cost: 12M + 0S + 3*a + 3*b3 + 23add.
      add(other) {
        aprjpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        if (isAm3) {
          let t02 = Fp.mul(X1, X2), t12 = Fp.mul(Y1, Y2), t22 = Fp.mul(Z1, Z2);
          let t32 = Fp.addN(X1, Y1);
          let t42 = Fp.addN(X2, Y2);
          t32 = Fp.mul(t32, t42);
          t42 = Fp.addN(t02, t12);
          t32 = Fp.subN(t32, t42);
          t42 = Fp.addN(Y1, Z1);
          let X32 = Fp.addN(Y2, Z2);
          t42 = Fp.mul(t42, X32);
          X32 = Fp.addN(t12, t22);
          t42 = Fp.subN(t42, X32);
          X32 = Fp.addN(X1, Z1);
          let Y32 = Fp.addN(X2, Z2);
          X32 = Fp.mul(X32, Y32);
          Y32 = Fp.addN(t02, t22);
          Y32 = Fp.subN(X32, Y32);
          let Z32 = Fp.mul(B, t22);
          X32 = Fp.subN(Y32, Z32);
          Z32 = Fp.addN(X32, X32);
          X32 = Fp.addN(X32, Z32);
          Z32 = Fp.subN(t12, X32);
          X32 = Fp.addN(t12, X32);
          Y32 = Fp.mul(B, Y32);
          t12 = Fp.addN(t22, t22);
          t22 = Fp.addN(t12, t22);
          Y32 = Fp.subN(Y32, t22);
          Y32 = Fp.subN(Y32, t02);
          t12 = Fp.addN(Y32, Y32);
          Y32 = Fp.addN(t12, Y32);
          t12 = Fp.addN(t02, t02);
          t02 = Fp.addN(t12, t02);
          t02 = Fp.subN(t02, t22);
          t12 = Fp.mul(t42, Y32);
          t22 = Fp.mul(t02, Y32);
          Y32 = Fp.mul(X32, Z32);
          Y32 = Fp.add(Y32, t22);
          X32 = Fp.mul(t32, X32);
          X32 = Fp.sub(X32, t12);
          Z32 = Fp.mul(t42, Z32);
          t12 = Fp.mul(t32, t02);
          Z32 = Fp.add(Z32, t12);
          return new Point(X32, Y32, Z32);
        }
        let X3 = Fp.ZERO, Y3 = Fp.ZERO, Z3 = Fp.ZERO;
        let t0 = Fp.mul(X1, X2);
        let t1 = Fp.mul(Y1, Y2);
        let t2 = Fp.mul(Z1, Z2);
        let t3 = Fp.add(X1, Y1);
        let t4 = Fp.add(X2, Y2);
        t3 = Fp.mul(t3, t4);
        t4 = Fp.add(t0, t1);
        t3 = Fp.sub(t3, t4);
        t4 = Fp.add(X1, Z1);
        let t5 = Fp.add(X2, Z2);
        t4 = Fp.mul(t4, t5);
        t5 = Fp.add(t0, t2);
        t4 = Fp.sub(t4, t5);
        t5 = Fp.add(Y1, Z1);
        X3 = Fp.add(Y2, Z2);
        t5 = Fp.mul(t5, X3);
        X3 = Fp.add(t1, t2);
        t5 = Fp.sub(t5, X3);
        Z3 = mulA(t4);
        X3 = Fp.mul(b3, t2);
        Z3 = Fp.add(X3, Z3);
        X3 = Fp.sub(t1, Z3);
        Z3 = Fp.add(t1, Z3);
        Y3 = Fp.mul(X3, Z3);
        t1 = Fp.add(t0, t0);
        t1 = Fp.add(t1, t0);
        t2 = mulA(t2);
        t4 = Fp.mul(b3, t4);
        t1 = Fp.add(t1, t2);
        t2 = Fp.sub(t0, t2);
        t2 = mulA(t2);
        t4 = Fp.add(t4, t2);
        t0 = Fp.mul(t1, t4);
        Y3 = Fp.add(Y3, t0);
        t0 = Fp.mul(t5, t4);
        X3 = Fp.mul(t3, X3);
        X3 = Fp.sub(X3, t0);
        t0 = Fp.mul(t3, t1);
        Z3 = Fp.mul(t5, Z3);
        Z3 = Fp.add(Z3, t0);
        return new Point(X3, Y3, Z3);
      }
      subtract(other) {
        aprjpoint(other);
        return this.add(other.negate());
      }
      is0() {
        return this.equals(Point.ZERO);
      }
      /**
       * Constant time multiplication.
       * Uses precomputed tables (signed fixed-window wNAF) when available.
       * Uses scalar blinding and avoids endomorphism splitting in the secret-scalar path.
       * @param scalar - by which the point would be multiplied
       * @returns New point
       */
      multiply(scalar) {
        if (!Fn.isValidNot0(scalar))
          throw new RangeError("invalid scalar: out of range");
        const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
        return normalize([p, f])[0];
      }
      /**
       * Non-constant-time multiplication. Uses width-4 wNAF with GLV endomorphism splitting
       * when available (two half-width scalars sharing one halved doubling chain).
       * It's faster, but should only be used when you don't care about
       * an exposed secret key e.g. sig verification, which works over *public* keys.
       */
      multiplyUnsafe(scalar) {
        const p = this;
        const sc = scalar;
        if (!Fn.isValid(sc))
          throw new RangeError("invalid scalar: out of range");
        if (sc === _0n7 || p.is0())
          return Point.ZERO;
        if (sc === _1n6)
          return p;
        if (wnaf.hasWindowSize(this))
          return wnaf.mulUnsafe(p, sc, normalize);
        const points = [];
        const scalars = [];
        pushWnafPair(points, scalars, p, sc);
        return mulAddUnsafe(Point, points, scalars);
      }
      /**
       * Non-constant-time double-scalar multiplication `a⋅this + b⋅other` (Strauss–Shamir).
       * Both walks share one doubling chain via {@link mulAddUnsafe}, and GLV endomorphism
       * (when available) halves the chain again by splitting each scalar into two half-width
       * parts. Used by ECDSA verification and public-key recovery for `R = u1⋅G + u2⋅P`.
       * Only for public scalars.
       */
      mulAddUnsafe(a, other, b) {
        aprjpoint(other);
        const points = [];
        const scalars = [];
        pushWnafPair(points, scalars, this, a);
        pushWnafPair(points, scalars, other, b);
        return mulAddUnsafe(Point, points, scalars);
      }
      /**
       * Converts Projective point to affine (x, y) coordinates.
       * (X, Y, Z) ∋ (x=X/Z, y=Y/Z).
       * @param invertedZ - Z^-1 (inverted zero) - optional, precomputation is useful for invertBatch
       */
      toAffine(invertedZ) {
        const p = this;
        let iz = invertedZ;
        if (iz != null && !Fp.isValid(iz))
          throw new RangeError('"invertedZ" expected valid field element');
        const { X, Y, Z } = p;
        if (Fp.eql(Z, Fp.ONE))
          return { x: X, y: Y };
        const is0 = p.is0();
        if (iz == null)
          iz = is0 ? Fp.ONE : Fp.inv(Z);
        const x = Fp.mul(X, iz);
        const y = Fp.mul(Y, iz);
        const zz = Fp.mul(Z, iz);
        if (is0)
          return { x: Fp.ZERO, y: Fp.ZERO };
        if (!Fp.eql(zz, Fp.ONE))
          throw new Error("invZ was invalid");
        return { x, y };
      }
      /**
       * Checks whether Point is free of torsion elements (is in prime subgroup).
       * Always torsion-free for cofactor=1 curves.
       */
      isTorsionFree() {
        if (cofactor === _1n6)
          return true;
        if (isTorsionFree)
          return isTorsionFree(Point, this);
        return wnaf.mulUnsafe(this, CURVE_ORDER).is0();
      }
      clearCofactor() {
        if (cofactor === _1n6)
          return this;
        if (clearCofactor)
          return clearCofactor(Point, this);
        return cofactor < Fn.ORDER ? this.multiplyUnsafe(cofactor) : wnaf.mulUnsafe(this, cofactor, normalize);
      }
      isSmallOrder() {
        if (cofactor === _1n6)
          return this.is0();
        return this.clearCofactor().is0();
      }
      toBytes(isCompressed = true) {
        abool2(isCompressed, "isCompressed");
        this.assertValidity();
        return encodePoint(Point, this, isCompressed);
      }
      toHex(isCompressed = true) {
        return bytesToHex2(this.toBytes(isCompressed));
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
    }
    const normalize = (points) => normalizeZ(Point, points);
    const wnaf = new ScalarMultiplier(Point, randomBytes4);
    if (wnaf.bits >= 6)
      Point.BASE.precompute(6);
    Object.freeze(Point.prototype);
    Object.freeze(Point);
    return Point;
  }
  function pprefix(hasEvenY) {
    return Uint8Array.of(hasEvenY ? 2 : 3);
  }
  function getWLengths(Fp, Fn) {
    return {
      secretKey: Fn.BYTES,
      publicKey: 1 + Fp.BYTES,
      publicKeyUncompressed: 1 + 2 * Fp.BYTES,
      publicKeyHasPrefix: true,
      // Raw compact `(r || s)` signature width; DER and recovered signatures use
      // different lengths outside this helper.
      signature: 2 * Fn.BYTES
    };
  }
  function ecdh(Point, ecdhOpts = {}) {
    validatePointCons(Point);
    validateObject(ecdhOpts, {}, { randomBytes: "function" });
    const { Fn } = Point;
    const randomBytes_ = _getOwnOption(ecdhOpts, "randomBytes") ?? randomBytes2;
    const lengths = Object.assign(getWLengths(Point.Fp, Fn), {
      seed: Math.max(getMinHashLength(Fn.ORDER), 16)
    });
    function isValidSecretKey(secretKey) {
      try {
        const num = Fn.fromBytes(secretKey);
        return Fn.isValidNot0(num);
      } catch (error) {
        return false;
      }
    }
    function isValidPublicKey(publicKey, isCompressed) {
      const { publicKey: comp, publicKeyUncompressed } = lengths;
      if (isCompressed !== void 0)
        abool2(isCompressed, "isCompressed");
      try {
        const l = publicKey.length;
        if (isCompressed === true && l !== comp)
          return false;
        if (isCompressed === false && l !== publicKeyUncompressed)
          return false;
        return !Point.fromBytes(publicKey).is0();
      } catch (error) {
        return false;
      }
    }
    function randomSecretKey(seed) {
      seed = seed === void 0 ? randomBytes_(lengths.seed) : seed;
      return mapHashToField(abytes2(seed, lengths.seed, "seed"), Fn.ORDER);
    }
    function getPublicKey(secretKey, isCompressed = true) {
      return Point.BASE.multiply(Fn.fromBytes(secretKey)).toBytes(isCompressed);
    }
    function isProbPub(item) {
      const { secretKey, publicKey, publicKeyUncompressed } = lengths;
      const allowedLengths = Fn._lengths;
      if (!isBytes2(item))
        return void 0;
      const l = abytes2(item, void 0, "key").length;
      const isPub = l === publicKey || l === publicKeyUncompressed;
      const isSec = l === secretKey || !!allowedLengths?.includes(l);
      if (isPub && isSec)
        return void 0;
      return isPub;
    }
    function getSharedSecret(secretKeyA, publicKeyB, isCompressed = true) {
      if (isProbPub(secretKeyA) === true)
        throw new Error("first arg must be private key");
      if (isProbPub(publicKeyB) === false)
        throw new Error("second arg must be public key");
      const s = Fn.fromBytes(secretKeyA);
      const b = Point.fromBytes(publicKeyB);
      if (b.is0())
        throw new Error("invalid public key: point at infinity");
      return b.multiply(s).toBytes(isCompressed);
    }
    const utils = {
      isValidSecretKey,
      isValidPublicKey,
      randomSecretKey
    };
    const keygen = createKeygen(randomSecretKey, getPublicKey);
    Object.freeze(utils);
    Object.freeze(lengths);
    return Object.freeze({ getPublicKey, getSharedSecret, keygen, Point, utils, lengths });
  }
  function ecdsa(Point, hash, ecdsaOpts = {}) {
    validatePointCons(Point);
    const hash_ = hash;
    ahash(hash_);
    validateObject(ecdsaOpts, {}, {
      hmac: "function",
      lowS: "boolean",
      randomBytes: "function",
      bits2int: "function",
      bits2int_modN: "function"
    });
    const opts = /* @__PURE__ */ Object.create(null);
    for (const k of ["hmac", "lowS", "randomBytes", "bits2int", "bits2int_modN"]) {
      const v = _getOwnOption(ecdsaOpts, k);
      if (v !== void 0)
        opts[k] = v;
    }
    const randomBytes4 = opts.randomBytes === void 0 ? randomBytes2 : opts.randomBytes;
    const hmac2 = opts.hmac === void 0 ? (key, msg) => hmac(hash_, key, msg) : opts.hmac;
    const { Fp, Fn } = Point;
    const { ORDER: CURVE_ORDER, BITS: fnBits } = Fn;
    const blindLength = getMinHashLength(CURVE_ORDER);
    const csprng = probeRandomBytes(randomBytes4, blindLength);
    const { keygen, getPublicKey, getSharedSecret, utils, lengths } = ecdh(Point, opts);
    const defaultSigOpts = {
      prehash: true,
      lowS: typeof opts.lowS === "boolean" ? opts.lowS : true,
      format: "compact",
      extraEntropy: false
    };
    const hasLargeRecoveryLifts = CURVE_ORDER * _2n4 + _1n6 < Fp.ORDER;
    function isBiggerThanHalfOrder(number) {
      const HALF = CURVE_ORDER >> _1n6;
      return number > HALF;
    }
    function validateRS(title, num) {
      if (!Fn.isValidNot0(num))
        throw new Error(`invalid signature ${title}: out of range 1..Point.Fn.ORDER`);
      return num;
    }
    function assertFieldSignIsSupported() {
      if (!Fp.isOdd)
        throw new Error("Field doesn't support isOdd");
    }
    function getRecoveryBit(x, y, r) {
      assertFieldSignIsSupported();
      return (x === r ? 0 : 2) | Number(Fp.isOdd(y));
    }
    function assertRecoverableCurve() {
      if (hasLargeRecoveryLifts)
        throw new Error('"recovered" sig type is not supported for cofactor >2 curves');
    }
    function validateSigLength(bytes, format) {
      validateSigFormat(format);
      const size = lengths.signature;
      const sizer = format === "compact" ? size : format === "recovered" ? size + 1 : void 0;
      return abytes2(bytes, sizer);
    }
    class Signature {
      r;
      s;
      recovery;
      constructor(r, s, recovery) {
        this.r = validateRS("r", r);
        this.s = validateRS("s", s);
        if (recovery != null) {
          assertRecoverableCurve();
          if (![0, 1, 2, 3].includes(recovery))
            throw new Error("invalid recovery id");
          this.recovery = recovery;
        }
        Object.freeze(this);
      }
      static fromBytes(bytes, format = defaultSigOpts.format) {
        validateSigLength(bytes, format);
        let recid;
        if (format === "der") {
          if (bytes.length > 2 * Fn.BYTES + 16)
            throw new DER.Err("invalid signature: DER signature too long");
          const { r: r2, s: s2 } = DER.toSig(abytes2(bytes), Fn.BYTES + 1);
          return new Signature(r2, s2);
        }
        if (format === "recovered") {
          recid = bytes[0];
          format = "compact";
          bytes = bytes.subarray(1);
        }
        const L = lengths.signature / 2;
        const r = bytes.subarray(0, L);
        const s = bytes.subarray(L, L * 2);
        return new Signature(Fn.fromBytes(r), Fn.fromBytes(s), recid);
      }
      static fromHex(hex, format) {
        return this.fromBytes(hexToBytes2(hex), format);
      }
      assertRecovery() {
        const { recovery } = this;
        if (recovery == null)
          throw new Error("invalid recovery id: must be present");
        return recovery;
      }
      addRecoveryBit(recovery) {
        return new Signature(this.r, this.s, recovery);
      }
      // Unlike the top-level helper below, this method expects a digest that has
      // already been hashed to the curve's message representative.
      recoverPublicKey(messageHash) {
        const { r, s } = this;
        const recovery = this.assertRecovery();
        const radj = recovery === 2 || recovery === 3 ? r + CURVE_ORDER : r;
        if (!Fp.isValid(radj))
          throw new Error("invalid recovery id: sig.r+curve.n != R.x");
        const x = Fp.toBytes(radj);
        const R = Point.fromBytes(concatBytes2(pprefix((recovery & 1) === 0), x));
        const ir = Fn.inv(radj);
        const h = bits2int_modN(abytes2(messageHash, void 0, "msgHash"));
        const u1 = Fn.create(-h * ir);
        const u2 = Fn.create(s * ir);
        const Q3 = Point.BASE.mulAddUnsafe(u1, R, u2);
        if (Q3.is0())
          throw new Error("invalid recovery: point at infinify");
        Q3.assertValidity();
        return Q3;
      }
      // Signatures should be low-s, to prevent malleability.
      hasHighS() {
        return isBiggerThanHalfOrder(this.s);
      }
      toBytes(format = defaultSigOpts.format) {
        validateSigFormat(format);
        if (format === "der")
          return hexToBytes2(DER.hexFromSig(this));
        const { r, s } = this;
        const rb = Fn.toBytes(r);
        const sb = Fn.toBytes(s);
        if (format === "recovered") {
          assertRecoverableCurve();
          return concatBytes2(Uint8Array.of(this.assertRecovery()), rb, sb);
        }
        return concatBytes2(rb, sb);
      }
      toHex(format) {
        return bytesToHex2(this.toBytes(format));
      }
    }
    Object.freeze(Signature.prototype);
    Object.freeze(Signature);
    const bits2int = opts.bits2int === void 0 ? function bits2int_def(bytes) {
      if (bytes.length > 8192)
        throw new Error("input is too large");
      const num = bytesToNumberBE(bytes);
      const delta = bytes.length * 8 - fnBits;
      return delta > 0 ? num >> BigInt(delta) : num;
    } : opts.bits2int;
    const bits2int_modN = opts.bits2int_modN === void 0 ? function bits2int_modN_def(bytes) {
      return Fn.create(bits2int(bytes));
    } : opts.bits2int_modN;
    const ORDER_MASK = bitMask(fnBits);
    function int2octets(num) {
      aInRange("num < 2^" + fnBits, num, _0n7, ORDER_MASK);
      return Fn.toBytes(num);
    }
    function validateMsgAndHash(message, prehash) {
      abytes2(message, void 0, "message");
      return prehash ? abytes2(hash_(message), void 0, "prehashed message") : message;
    }
    function prepSig(message, secretKey, opts2) {
      const { lowS, prehash, extraEntropy, format } = validateSigOpts(opts2, defaultSigOpts);
      message = validateMsgAndHash(message, prehash);
      const h1int = bits2int_modN(message);
      const d = Fn.fromBytes(secretKey);
      if (!Fn.isValidNot0(d))
        throw new Error("invalid private key");
      const seedArgs = [int2octets(d), int2octets(h1int)];
      if (extraEntropy !== false) {
        const e = extraEntropy === true ? randomBytes4(lengths.secretKey) : extraEntropy;
        seedArgs.push(abytes2(e, void 0, "extraEntropy"));
      }
      const seed = concatBytes2(...seedArgs);
      const m = h1int;
      function k2sig(kBytes) {
        const k = bits2int(kBytes);
        if (!Fn.isValidNot0(k))
          return;
        const q = Point.BASE.multiply(k).toAffine();
        const r = Fn.create(q.x);
        if (r === _0n7)
          return;
        let s;
        if (csprng !== void 0) {
          const b = bytesToNumberBE(mapHashToField(csprng(blindLength), CURVE_ORDER));
          const ibk = Fn.inv(Fn.mul(b, k));
          const bm = Fn.mul(b, m);
          const bd = Fn.mul(b, d);
          s = Fn.create(ibk * Fn.create(bm + bd * r));
        } else {
          const ik = invertCt(k, CURVE_ORDER);
          s = Fn.create(ik * Fn.create(m + r * d));
        }
        if (s === _0n7)
          return;
        let recovery = getRecoveryBit(q.x, q.y, r);
        let normS = s;
        if (lowS && isBiggerThanHalfOrder(s)) {
          normS = Fn.neg(s);
          recovery ^= 1;
        }
        return new Signature(r, normS, hasLargeRecoveryLifts ? void 0 : recovery);
      }
      return { seed, k2sig, format };
    }
    function sign(message, secretKey, opts2 = {}) {
      const { seed, k2sig, format } = prepSig(message, secretKey, opts2);
      const drbg = createHmacDrbg(hash_.outputLen, Fn.BYTES, hmac2);
      const sig = drbg(seed, k2sig);
      return sig.toBytes(format);
    }
    let publicKeyLengths;
    function getPublicKeyLengths() {
      if (publicKeyLengths !== void 0)
        return publicKeyLengths;
      const res = [];
      const encodings = [
        [Point.BASE, true],
        [Point.BASE, false],
        [Point.ZERO, true]
      ];
      for (const [p, isCompressed] of encodings) {
        try {
          const len = p.toBytes(isCompressed).length;
          if (!res.includes(len))
            res.push(len);
        } catch {
        }
      }
      return publicKeyLengths = res;
    }
    function verify(signature, message, publicKey, opts2 = {}) {
      const { lowS, prehash, format } = validateSigOpts(opts2, defaultSigOpts);
      publicKey = abytes2(publicKey, void 0, "publicKey");
      const pubLens = getPublicKeyLengths();
      if (!pubLens.includes(publicKey.length))
        throw new RangeError(`"publicKey" expected Uint8Array of length ${pubLens.join(" or ")}, got length=${publicKey.length}`);
      message = validateMsgAndHash(message, prehash);
      if (!isBytes2(signature)) {
        const end = signature instanceof Signature ? ", use sig.toBytes()" : "";
        throw new TypeError("verify expects Uint8Array signature" + end);
      }
      validateSigLength(signature, format);
      try {
        const sig = Signature.fromBytes(signature, format);
        const P = Point.fromBytes(publicKey);
        if (P.is0())
          return false;
        if (lowS && sig.hasHighS())
          return false;
        const { r, s } = sig;
        const h = bits2int_modN(message);
        const is = Fn.inv(s);
        const u1 = Fn.create(h * is);
        const u2 = Fn.create(r * is);
        const R = Point.BASE.mulAddUnsafe(u1, P, u2);
        if (R.is0())
          return false;
        const q = R.toAffine();
        const v = Fn.create(q.x);
        if (v !== r)
          return false;
        if (format === "recovered" && sig.recovery !== getRecoveryBit(q.x, q.y, r))
          return false;
        return true;
      } catch (e) {
        return false;
      }
    }
    function recoverPublicKey(signature, message, opts2 = {}) {
      const { prehash } = validateSigOpts(opts2, defaultSigOpts);
      message = validateMsgAndHash(message, prehash);
      return Signature.fromBytes(signature, "recovered").recoverPublicKey(message).toBytes();
    }
    return Object.freeze({
      keygen,
      getPublicKey,
      getSharedSecret,
      utils,
      lengths,
      Point,
      sign,
      verify,
      recoverPublicKey,
      Signature,
      hash: hash_
    });
  }
  var divNearest, _0n7, _1n6, _2n4, _3n2, _4n4;
  var init_weierstrass = __esm({
    "node_modules/@noble/curves/abstract/weierstrass.js"() {
      init_hmac();
      init_utils();
      init_utils2();
      init_curve();
      init_der();
      init_modular();
      divNearest = (num, den) => (num + (num >= 0 ? den : -den) / _2n4) / den;
      _0n7 = /* @__PURE__ */ BigInt(0);
      _1n6 = /* @__PURE__ */ BigInt(1);
      _2n4 = /* @__PURE__ */ BigInt(2);
      _3n2 = /* @__PURE__ */ BigInt(3);
      _4n4 = /* @__PURE__ */ BigInt(4);
    }
  });

  // node_modules/@noble/hashes/_u64.js
  function setU64FromNum(view, byteOffset, n, isLE2) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
    view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
  }
  var fromNumH, fromNumL;
  var init_u64 = __esm({
    "node_modules/@noble/hashes/_u64.js"() {
      fromNumH = (n) => n / 2 ** 32 | 0;
      fromNumL = (n) => n >>> 0;
    }
  });

  // node_modules/@noble/hashes/_md.js
  function _primeRoots(out, fn, check) {
    let h = 0;
    for (let p = 2, i = 0; i < out.length; p++) {
      let d = 2;
      while (p % d)
        d++;
      if (d === p) {
        const w = fn(p) % 1 * 2 ** 32 | 0;
        out[i++] = w;
        h = (h << 5) - h + w | 0;
      }
    }
    if (h !== check)
      throw new Error("invalid SHA2 constants");
    return out;
  }
  var HashMD, SHA256_IV, SHA384_IV;
  var init_md = __esm({
    "node_modules/@noble/hashes/_md.js"() {
      init_u64();
      init_utils();
      HashMD = class {
        blockLen;
        outputLen;
        canXOF = false;
        padOffset;
        isLE;
        // For partial updates less than block size
        buffer;
        view;
        finished = false;
        length = 0;
        pos = 0;
        destroyed = false;
        constructor(blockLen, outputLen, padOffset, isLE2) {
          anumber(blockLen, "blockLen");
          anumber(outputLen, "outputLen");
          anumber(padOffset, "padOffset");
          abool(isLE2, "isLE");
          this.blockLen = blockLen;
          this.outputLen = outputLen;
          this.padOffset = padOffset;
          this.isLE = isLE2;
          this.buffer = new Uint8Array(blockLen);
          this.view = createView(this.buffer);
        }
        update(data) {
          aexists(this);
          abytes(data);
          const { view, buffer, blockLen } = this;
          const len = data.length;
          let processed = false;
          for (let pos = 0; pos < len; ) {
            const take = Math.min(blockLen - this.pos, len - pos);
            if (take === blockLen) {
              if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
                buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
                this.process(view, 0);
                buffer.fill(0);
                pos += blockLen;
                processed = true;
                continue;
              }
              const dataView = createView(data);
              for (; blockLen <= len - pos; pos += blockLen)
                this.process(dataView, pos);
              processed = true;
              continue;
            }
            buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
            this.pos += take;
            pos += take;
            if (this.pos === blockLen) {
              this.process(view, 0);
              this.pos = 0;
              processed = true;
            }
          }
          this.length += data.length;
          if (processed)
            this.roundClean();
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          this.finished = true;
          const { buffer, view, blockLen, isLE: isLE2 } = this;
          let { pos } = this;
          buffer[pos++] = 128;
          buffer.fill(0, pos);
          if (this.padOffset > blockLen - pos) {
            this.process(view, 0);
            buffer.fill(0);
          }
          setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
          this.process(view, 0);
          this.roundClean();
          const len = this.outputLen;
          const outLen = len / 4;
          const state = this.get();
          if (len % 4 || outLen > state.length)
            throw new Error("invalid outputLen");
          for (let i = 0, p = 0; i < outLen; i++, p += 4) {
            const w = state[i];
            if (isLE2) {
              out[p] = w;
              out[p + 1] = w >>> 8;
              out[p + 2] = w >>> 16;
              out[p + 3] = w >>> 24;
            } else {
              out[p] = w >>> 24;
              out[p + 1] = w >>> 16;
              out[p + 2] = w >>> 8;
              out[p + 3] = w;
            }
          }
        }
        digest() {
          const { buffer, outputLen } = this;
          this.digestInto(buffer);
          const res = buffer.slice(0, outputLen);
          this.destroy();
          return res;
        }
        _cloneIntoMeta(to) {
          const { buffer, length, finished, destroyed, pos } = this;
          to.destroyed = destroyed;
          to.finished = finished;
          to.length = length;
          to.pos = pos;
          if (pos)
            to.buffer.set(buffer);
          return to;
        }
        clone() {
          return this._cloneInto();
        }
      };
      SHA256_IV = /* @__PURE__ */ _primeRoots(
        /* @__PURE__ */ new Uint32Array(8),
        Math.sqrt,
        -1516613119
      );
      SHA384_IV = /* @__PURE__ */ Uint32Array.from([
        3418070365,
        3238371032,
        1654270250,
        914150663,
        2438529370,
        812702999,
        355462360,
        4144912697,
        1731405415,
        4290775857,
        2394180231,
        1750603025,
        3675008525,
        1694076839,
        1203062813,
        3204075428
      ]);
    }
  });

  // node_modules/@noble/hashes/sha2.js
  function setBig32(out, pos, word) {
    out[pos] = word >>> 24;
    out[pos + 1] = word >>> 16;
    out[pos + 2] = word >>> 8;
    out[pos + 3] = word;
  }
  function sha256Compress(S, W) {
    let A = S[0], B = S[1], C = S[2], D2 = S[3], E = S[4], F3 = S[5], G = S[6], H = S[7];
    let T1 = 0, T2 = 0;
    for (let i = 0; i < 64; i += 2) {
      const j = i & 15;
      let w0 = W[j];
      if (i >= 16) {
        const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
        w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j] = w0;
      }
      T1 = ((H + SHA256_K[i] | 0) + w0 | 0) + (G ^ E & (F3 ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F3;
      F3 = E;
      E = D2 + T1 | 0;
      D2 = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
      const j1 = i + 1 & 15;
      let w1 = W[j1];
      if (i >= 16) {
        const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
        w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j1] = w1;
      }
      T1 = ((H + SHA256_K[i + 1] | 0) + w1 | 0) + (G ^ E & (F3 ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F3;
      F3 = E;
      E = D2 + T1 | 0;
      D2 = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    S[0] = A + S[0] | 0;
    S[1] = B + S[1] | 0;
    S[2] = C + S[2] | 0;
    S[3] = D2 + S[3] | 0;
    S[4] = E + S[4] | 0;
    S[5] = F3 + S[5] | 0;
    S[6] = G + S[6] | 0;
    S[7] = H + S[7] | 0;
  }
  function sha256OneShotCore(input, len, IV, outputLen, W, S) {
    S.set(IV);
    for (let start = 0; ; start += 64) {
      const blockLen = Math.min(64, Math.max(0, len - start));
      let pos = 0;
      for (; pos + 4 <= blockLen; pos += 4) {
        const offset = start + pos;
        W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
      }
      for (let i = pos >>> 2; i < 16; i++)
        W[i] = 0;
      let word = 0;
      let shift = 24;
      for (; pos < blockLen; pos++, shift -= 8)
        word |= input[start + pos] << shift;
      if (len >= start && blockLen < 64)
        W[pos >>> 2] = word | 128 << shift;
      const last = len - start < 56;
      if (last)
        W[15] = len * 8;
      sha256Compress(S, W);
      if (last)
        break;
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
      setBig32(out, pos, S[pos >>> 2]);
    return out;
  }
  function sha256HashOneShot(input, len, IV, outputLen) {
    const shared = !sha256OneShotBusy;
    const W = shared ? SHA256_W : new Int32Array(16);
    const S = shared ? SHA256_S : new Int32Array(8);
    if (shared)
      sha256OneShotBusy = true;
    try {
      return sha256OneShotCore(input, len, IV, outputLen, W, S);
    } finally {
      for (let i = 0; i < 16; i++)
        W[i] = 0;
      for (let i = 0; i < 8; i++)
        S[i] = 0;
      if (shared)
        sha256OneShotBusy = false;
    }
  }
  function sha256Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
  }
  function sha512Compress(S, Wh, Wl) {
    let Ah = S[0] | 0;
    let Al = S[1] | 0;
    let Bh = S[2] | 0;
    let Bl = S[3] | 0;
    let Ch = S[4] | 0;
    let Cl = S[5] | 0;
    let Dh = S[6] | 0;
    let Dl = S[7] | 0;
    let Eh = S[8] | 0;
    let El = S[9] | 0;
    let Fh = S[10] | 0;
    let Fl = S[11] | 0;
    let Gh = S[12] | 0;
    let Gl = S[13] | 0;
    let Hh = S[14] | 0;
    let Hl = S[15] | 0;
    for (let i = 0; i < 80; i++) {
      const j = i & 15;
      if (i >= 16) {
        const xh = Wh[j + 1 & 15];
        const xl = Wl[j + 1 & 15];
        const yh = Wh[j + 14 & 15];
        const yl = Wl[j + 14 & 15];
        const s0h = xh >>> 1 ^ xl << 31 ^ xh >>> 8 ^ xl << 24 ^ xh >>> 7;
        const s0l = xh << 31 ^ xl >>> 1 ^ xh << 24 ^ xl >>> 8 ^ xh << 25 ^ xl >>> 7;
        const s1h = yh >>> 19 ^ yl << 13 ^ yh << 3 ^ yl >>> 29 ^ yh >>> 6;
        const s1l = yh << 13 ^ yl >>> 19 ^ yh >>> 29 ^ yl << 3 ^ yh << 26 ^ yl >>> 6;
        const lo = Wl[j + 9 & 15] + Wl[j] + (s0l >>> 0) + (s1l >>> 0);
        Wh[j] = Wh[j + 9 & 15] + Wh[j] + s0h + s1h + (lo / 2 ** 32 | 0);
        Wl[j] = lo;
      }
      const S1h = Eh >>> 14 ^ El << 18 ^ Eh >>> 18 ^ El << 14 ^ Eh << 23 ^ El >>> 9;
      const S1l = Eh << 18 ^ El >>> 14 ^ Eh << 14 ^ El >>> 18 ^ Eh >>> 9 ^ El << 23;
      const t1l = (Hl >>> 0) + SHA512_K[2 * i + 1] + Wl[j] + ((Gl ^ El & (Fl ^ Gl)) >>> 0) + (S1l >>> 0);
      const T1h = Hh + SHA512_K[2 * i] + Wh[j] + (Gh ^ Eh & (Fh ^ Gh)) + S1h;
      const S0h = Ah >>> 28 ^ Al << 4 ^ Ah << 30 ^ Al >>> 2 ^ Ah << 25 ^ Al >>> 7;
      const S0l = Ah << 4 ^ Al >>> 28 ^ Ah >>> 2 ^ Al << 30 ^ Ah >>> 7 ^ Al << 25;
      const MAJh = Ah & Bh ^ Ch & (Ah ^ Bh);
      const MAJl = Al & Bl ^ Cl & (Al ^ Bl);
      Hh = Gh;
      Hl = Gl;
      Gh = Fh;
      Gl = Fl;
      Fh = Eh;
      Fl = El;
      const el = (Dl >>> 0) + t1l;
      Eh = Dh + T1h + (el / 2 ** 32 | 0) | 0;
      El = el | 0;
      Dh = Ch;
      Dl = Cl;
      Ch = Bh;
      Cl = Bl;
      Bh = Ah;
      Bl = Al;
      const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
      Ah = T1h + S0h + MAJh + (al / 2 ** 32 | 0) | 0;
      Al = al | 0;
    }
    let l = (S[1] >>> 0) + (Al >>> 0);
    S[0] += Ah + (l / 2 ** 32 | 0);
    S[1] = l;
    l = (S[3] >>> 0) + (Bl >>> 0);
    S[2] += Bh + (l / 2 ** 32 | 0);
    S[3] = l;
    l = (S[5] >>> 0) + (Cl >>> 0);
    S[4] += Ch + (l / 2 ** 32 | 0);
    S[5] = l;
    l = (S[7] >>> 0) + (Dl >>> 0);
    S[6] += Dh + (l / 2 ** 32 | 0);
    S[7] = l;
    l = (S[9] >>> 0) + (El >>> 0);
    S[8] += Eh + (l / 2 ** 32 | 0);
    S[9] = l;
    l = (S[11] >>> 0) + (Fl >>> 0);
    S[10] += Fh + (l / 2 ** 32 | 0);
    S[11] = l;
    l = (S[13] >>> 0) + (Gl >>> 0);
    S[12] += Gh + (l / 2 ** 32 | 0);
    S[13] = l;
    l = (S[15] >>> 0) + (Hl >>> 0);
    S[14] += Hh + (l / 2 ** 32 | 0);
    S[15] = l;
  }
  function sha512PaddedWord(input, len, pos) {
    if (pos + 4 <= len)
      return input[pos] << 24 | input[pos + 1] << 16 | input[pos + 2] << 8 | input[pos + 3];
    let word = 0;
    for (let k = 0; k < 4 && pos + k <= len; k++)
      word |= (pos + k < len ? input[pos + k] : 128) << 24 - 8 * k;
    return word;
  }
  function sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl) {
    S.set(IV);
    const end = len < 112 ? 128 : 256;
    for (let block = 0; block < end; block += 128) {
      for (let i = 0; i < 16; i++) {
        Wh[i] = sha512PaddedWord(input, len, block + i * 8);
        Wl[i] = sha512PaddedWord(input, len, block + i * 8 + 4);
      }
      if (block + 128 === end)
        Wl[15] = len * 8;
      sha512Compress(S, Wh, Wl);
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
      setBig32(out, pos, S[pos >>> 2]);
    return out;
  }
  function sha512HashOneShot(input, len, IV, outputLen) {
    const shared = !sha512OneShotBusy;
    const S = shared ? SHA512_S : new Int32Array(16);
    const Wh = shared ? SHA512_W_H : new Uint32Array(16);
    const Wl = shared ? SHA512_W_L : new Uint32Array(16);
    if (shared)
      sha512OneShotBusy = true;
    try {
      return sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl);
    } finally {
      clean(S, Wh, Wl);
      if (shared)
        sha512OneShotBusy = false;
    }
  }
  function sha512Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 239, (input, len) => sha512HashOneShot(input, len, IV, outputLen));
  }
  var SHA256_K, SHA256_W, sha256OneShotBusy, SHA256_S, SHA2_32B, _SHA256, SHA512_K, SHA512_W_H, SHA512_W_L, SHA512_S, sha512OneShotBusy, SHA2_64B, _SHA384, sha256, sha384;
  var init_sha2 = __esm({
    "node_modules/@noble/hashes/sha2.js"() {
      init_md();
      init_utils();
      SHA256_K = /* @__PURE__ */ _primeRoots(
        /* @__PURE__ */ new Int32Array(64),
        Math.cbrt,
        -366505483
      );
      SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
      sha256OneShotBusy = false;
      SHA256_S = /* @__PURE__ */ new Int32Array(8);
      SHA2_32B = class extends HashMD {
        // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
        S;
        constructor(outputLen, IV) {
          super(64, outputLen, 8, false);
          const S = new Int32Array(8);
          S.set(IV);
          this.S = S;
        }
        get() {
          return this.S;
        }
        _cloneInto(to) {
          (to ||= new this.constructor()).S.set(this.S);
          return this._cloneIntoMeta(to);
        }
        process(view, offset) {
          for (let i = 0; i < 16; i++, offset += 4)
            SHA256_W[i] = view.getInt32(offset, false);
          sha256Compress(this.S, SHA256_W);
        }
        roundClean() {
          for (let i = 0; i < 16; i++)
            SHA256_W[i] = 0;
        }
        destroy() {
          this.destroyed = true;
          this.buffer.fill(0);
          for (let i = 0; i < 8; i++)
            this.S[i] = 0;
        }
      };
      _SHA256 = class extends SHA2_32B {
        constructor() {
          super(32, SHA256_IV);
        }
      };
      SHA512_K = /* @__PURE__ */ (() => {
        const K = new Uint32Array(160);
        const big = BigInt;
        const _2n6 = big(2);
        const _3n4 = big(3);
        const _2_32n = big(2 ** 32);
        for (let p = 2, i = 0; i < 160; p++) {
          let d = 2;
          while (p % d)
            d++;
          if (d < p)
            continue;
          const n = big(p) << big(192);
          let y = big(Math.ceil(Math.cbrt(p) * 2 ** 40)) << big(24);
          let x;
          do {
            x = y;
            y = (_2n6 * x + n / (x * x)) / _3n4;
          } while (y < x);
          K[i++] = Number(x / _2_32n);
          K[i++] = Number(x % _2_32n);
        }
        return K;
      })();
      SHA512_W_H = /* @__PURE__ */ new Uint32Array(16);
      SHA512_W_L = /* @__PURE__ */ new Uint32Array(16);
      SHA512_S = /* @__PURE__ */ new Int32Array(16);
      sha512OneShotBusy = false;
      SHA2_64B = class extends HashMD {
        // Chaining value as sixteen high/low u32 halves: Ah, Al, Bh, Bl, ..., Hh, Hl. The shared
        // compressor updates it in place, so `process()` copies no state in or out. Int32Array matches
        // the compressor's other callers (one element type at every call site).
        S;
        constructor(outputLen, IV) {
          super(128, outputLen, 16, false);
          this.S = new Int32Array(IV);
        }
        get() {
          return this.S;
        }
        _cloneInto(to) {
          (to ||= new this.constructor()).S.set(this.S);
          return this._cloneIntoMeta(to);
        }
        process(view, offset) {
          for (let i = 0; i < 16; i++, offset += 8) {
            SHA512_W_H[i] = view.getUint32(offset);
            SHA512_W_L[i] = view.getUint32(offset + 4);
          }
          sha512Compress(this.S, SHA512_W_H, SHA512_W_L);
        }
        roundClean() {
          clean(SHA512_W_H, SHA512_W_L);
        }
        destroy() {
          this.destroyed = true;
          clean(this.buffer, this.S);
        }
      };
      _SHA384 = class extends SHA2_64B {
        constructor() {
          super(48, SHA384_IV);
        }
      };
      sha256 = /* @__PURE__ */ sha256Wrap(
        /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(1)),
        SHA256_IV
      );
      sha384 = /* @__PURE__ */ sha512Wrap(
        /* @__PURE__ */ _createHasher(() => new _SHA384(), /* @__PURE__ */ oidNist(2)),
        SHA384_IV
      );
    }
  });

  // node_modules/@noble/curves/ed25519.js
  function ed25519_pow_2_252_3(x) {
    const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
    const P = ed25519_CURVE_p;
    const x2 = x * x % P;
    const b2 = x2 * x % P;
    const b4 = pow2(b2, _2n5, P) * b2 % P;
    const b5 = pow2(b4, _1n7, P) * x % P;
    const b10 = pow2(b5, _5n2, P) * b5 % P;
    const b20 = pow2(b10, _10n, P) * b10 % P;
    const b40 = pow2(b20, _20n, P) * b20 % P;
    const b80 = pow2(b40, _40n, P) * b40 % P;
    const b160 = pow2(b80, _80n, P) * b80 % P;
    const b240 = pow2(b160, _80n, P) * b80 % P;
    const b250 = pow2(b240, _10n, P) * b10 % P;
    const pow_p_5_8 = pow2(b250, _2n5, P) * x % P;
    return { pow_p_5_8, b2 };
  }
  function adjustScalarBytes(bytes) {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    return bytes;
  }
  function uvRatio(u, v) {
    const P = ed25519_CURVE_p;
    const v3 = mod(v * v * v, P);
    const v7 = mod(v3 * v3 * v, P);
    const pow3 = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
    let x = mod(u * v3 * pow3, P);
    const vx2 = mod(v * x * x, P);
    const root1 = x;
    const root2 = mod(x * ED25519_SQRT_M1, P);
    const useRoot1 = vx2 === u;
    const useRoot2 = vx2 === mod(-u, P);
    const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
    if (useRoot1)
      x = root1;
    if (useRoot2 || noRoot)
      x = root2;
    if (isNegativeLE(x, P))
      x = mod(-x, P);
    return { isValid: useRoot1 || useRoot2, value: x };
  }
  var _0n8, _1n7, _2n5, _3n3, _5n2, _8n3, ed25519_CURVE_p, ed25519_CURVE, ED25519_SQRT_M1, ed25519_Point, x25519;
  var init_ed25519 = __esm({
    "node_modules/@noble/curves/ed25519.js"() {
      init_edwards();
      init_modular();
      init_montgomery();
      _0n8 = /* @__PURE__ */ BigInt(0);
      _1n7 = /* @__PURE__ */ BigInt(1);
      _2n5 = /* @__PURE__ */ BigInt(2);
      _3n3 = /* @__PURE__ */ BigInt(3);
      _5n2 = /* @__PURE__ */ BigInt(5);
      _8n3 = /* @__PURE__ */ BigInt(8);
      ed25519_CURVE_p = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
      ed25519_CURVE = /* @__PURE__ */ (() => ({
        p: ed25519_CURVE_p,
        n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
        h: _8n3,
        a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
        d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
        Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
        Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
      }))();
      ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
      ed25519_Point = /* @__PURE__ */ edwards(ed25519_CURVE, { uvRatio });
      x25519 = /* @__PURE__ */ (() => {
        const P = ed25519_CURVE_p;
        const powPminus2 = (x) => {
          const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
          return mod(pow2(pow_p_5_8, _3n3, P) * b2, P);
        };
        return montgomery({
          P,
          type: "x25519",
          powPminus2,
          adjustScalarBytes,
          // ~3x faster fixed-base: [k]B on the birationally-equivalent Edwards curve using cached
          // base tables, mapped back via u = (1+y)/(1-y) = (Z+Y)/(Z-Y) with one Fermat inversion.
          // Same construction as libsodium's crypto_scalarmult_curve25519_base.
          scalarMultBase: (k) => {
            const kn = mod(k, ed25519_Point.Fn.ORDER);
            if (kn === _0n8)
              return _0n8;
            const p = ed25519_Point.BASE.multiply(kn);
            return mod((p.Z + p.Y) * powPminus2(mod(p.Z - p.Y, P)), P);
          }
        });
      })();
    }
  });

  // node_modules/@noble/curves/nist.js
  var p256_CURVE, p384_CURVE, p256_Point, p256, p384_Point, p384;
  var init_nist = __esm({
    "node_modules/@noble/curves/nist.js"() {
      init_sha2();
      init_weierstrass();
      p256_CURVE = /* @__PURE__ */ (() => ({
        p: BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        n: BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        h: BigInt(1),
        a: BigInt("0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
        b: BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        Gx: BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        Gy: BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
      }))();
      p384_CURVE = /* @__PURE__ */ (() => ({
        p: BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
        n: BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
        h: BigInt(1),
        a: BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc"),
        b: BigInt("0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
        Gx: BigInt("0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
        Gy: BigInt("0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
      }))();
      p256_Point = /* @__PURE__ */ weierstrass(p256_CURVE);
      p256 = /* @__PURE__ */ ecdsa(p256_Point, sha256);
      p384_Point = /* @__PURE__ */ weierstrass(p384_CURVE);
      p384 = /* @__PURE__ */ ecdsa(p384_Point, sha384);
    }
  });

  // node_modules/@noble/hashes/hkdf.js
  function extract(hash, ikm, salt) {
    ahash(hash);
    if (salt === void 0)
      salt = new Uint8Array(hash.outputLen);
    return hmac(hash, salt, ikm);
  }
  function expand(hash, prk, info, length = 32, _recycled) {
    ahash(hash);
    anumber(length, "length");
    abytes(prk, void 0, "prk");
    const olen = hash.outputLen;
    if (prk.length < olen)
      throw new Error('"prk" must be at least HashLen octets');
    if (length > 255 * olen)
      throw new Error("Length must be <= 255*HashLen");
    const blocks = Math.ceil(length / olen);
    if (info === void 0)
      info = EMPTY_BUFFER;
    else
      abytes(info, void 0, "info");
    if (!blocks) {
      if (_recycled)
        clean(prk);
      return new Uint8Array();
    }
    const okm = _recycled && blocks === 1 ? prk : new Uint8Array(blocks * olen);
    const { iHash, oHash } = hmac.create(hash, prk);
    const T = _recycled ? prk : new Uint8Array(olen);
    const worker = blocks > 1 ? _recycled?.iHash || hash.create() : void 0;
    for (let counter = 0; counter < blocks - 1; counter++) {
      HKDF_COUNTER[0] = counter + 1;
      const iWork = iHash._cloneInto(worker);
      if (counter)
        iWork.update(T);
      iWork.update(info).update(HKDF_COUNTER).digestInto(T);
      oHash._cloneInto(worker).update(T).digestInto(T);
      okm.set(T, olen * counter);
    }
    HKDF_COUNTER[0] = blocks;
    if (blocks > 1)
      iHash.update(T);
    iHash.update(info).update(HKDF_COUNTER).digestInto(T);
    oHash.update(T).digestInto(T);
    okm.set(T, olen * (blocks - 1));
    iHash.destroy();
    oHash.destroy();
    worker?.destroy();
    if (T !== okm)
      clean(T);
    clean(HKDF_COUNTER);
    if (length === okm.length)
      return okm;
    const res = okm.slice(0, length);
    clean(okm);
    return res;
  }
  var HKDF_COUNTER, EMPTY_BUFFER;
  var init_hkdf = __esm({
    "node_modules/@noble/hashes/hkdf.js"() {
      init_hmac();
      init_utils();
      HKDF_COUNTER = /* @__PURE__ */ Uint8Array.of(0);
      EMPTY_BUFFER = /* @__PURE__ */ Uint8Array.of();
    }
  });

  // node_modules/@noble/hashes/sha3.js
  function keccakP1600BI(s, rounds) {
    const t = SHA3_SCRATCH;
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    const start = 24 - rounds;
    for (let round = start & ~1; round < 24; round++) {
      if (round < start)
        t.set(s);
      else {
        const a = s, b = t;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
      round++;
      {
        const a = t, b = s;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
    }
  }
  function unshuffle32(x) {
    let t = (x ^ x >>> 1) & 572662306;
    x ^= t ^ t << 1;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 8) & 65280;
    return x ^ t ^ t << 8;
  }
  function shuffle32(x) {
    let t = (x ^ x >>> 8) & 65280;
    x ^= t ^ t << 8;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 1) & 572662306;
    return x ^ t ^ t << 1;
  }
  function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const lo = unshuffle32(s[i]);
      const hi = unshuffle32(s[i + 1]);
      s[i] = lo & 65535 | hi << 16;
      s[i + 1] = lo >>> 16 | hi & 4294901760;
    }
  }
  function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const ev = s[i];
      const od = s[i + 1];
      s[i] = shuffle32(ev & 65535 | od << 16);
      s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
    }
  }
  function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
  }
  function wipeScratch() {
    for (let i = 0; i < 50; i++)
      SHA3_SCRATCH[i] = 0;
  }
  function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    keccakP1600BI(s, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
      for (let i = 0; i < rateWords; i += 2) {
        const lo = unshuffle32(data[offset + i]);
        const hi = unshuffle32(data[offset + i + 1]);
        s[i] ^= lo & 65535 | hi << 16;
        s[i + 1] ^= lo >>> 16 | hi & 4294901760;
      }
      keccakP1600BI(s, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  function keccakP(s, rounds = 24) {
    if (!(s instanceof Uint32Array))
      throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
    if (s.length !== 50)
      throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
    checkRounds(rounds);
    keccakP1600(_i32(s), rounds);
  }
  function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
    for (let i = 0; i < len; i++)
      state[i] = input[i];
    state[len] ^= suffix;
    const inWords = (len >>> 3) + 1 << 1;
    const lastInTail = len >= blockLen - 8;
    if (lastInTail)
      state[blockLen - 1] ^= 128;
    swap32IfBE(state32);
    toBI(stateI32, inWords);
    if (!lastInTail)
      stateI32[(blockLen >>> 2) - 1] = -2147483648;
    flipLC(stateI32);
    keccakP1600BI(stateI32, 24);
    flipLC(stateI32);
    fromBI(stateI32, outputLen + 7 >>> 3 << 1);
    swap32IfBE(state32);
    wipeScratch();
    const out = new Uint8Array(outputLen);
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    return out;
  }
  var SHA3_IOTA, SHA3_SCRATCH, rotl, setBytes, checkRounds, Keccak, KeccakFixed, genKeccak, sha3_256, genShake, shake256;
  var init_sha3 = __esm({
    "node_modules/@noble/hashes/sha3.js"() {
      init_utils();
      SHA3_IOTA = /* @__PURE__ */ (() => {
        const t = new Int32Array(48);
        for (let round = 0, R = 1; round < 24; round++) {
          for (let j = 0; j < 7; j++) {
            R = (R << 1 ^ (R >> 7) * 113) & 255;
            if (R & 2) {
              if (j === 0)
                t[round] ^= 1;
              else
                t[round + 24] ^= 1 << (1 << j - 1) - 1;
            }
          }
        }
        return t;
      })();
      SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
      rotl = (x, s) => x << s | x >>> 32 - s;
      setBytes = Uint8Array.prototype.set;
      checkRounds = (rounds) => {
        anumber(rounds, "rounds");
        if (rounds < 1 || rounds > 24)
          throw new Error('"rounds" expected integer 1..24');
      };
      Keccak = class _Keccak {
        state;
        pos = 0;
        posOut = 0;
        finished = false;
        state32;
        // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
        stateI32;
        stateI32Src;
        destroyed = false;
        blockLen;
        suffix;
        outputLen;
        canXOF;
        enableXOF = false;
        rounds;
        // NOTE: we accept arguments in bytes instead of bits here.
        constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
          anumber(blockLen, "blockLen");
          anumber(suffix, "suffix");
          anumber(rounds, "rounds");
          abool(enableXOF, "enableXOF");
          this.blockLen = blockLen;
          this.suffix = suffix;
          this.outputLen = outputLen;
          this.enableXOF = enableXOF;
          this.canXOF = enableXOF;
          this.rounds = rounds;
          anumber(outputLen, "outputLen");
          if (!(0 < blockLen && blockLen < 200))
            throw new Error('"blockLen" must be 1..199');
          const buffer = new ArrayBuffer(200);
          this.state = new Uint8Array(buffer);
          this.state32 = this.stateI32Src = new Uint32Array(buffer);
          this.stateI32 = new Int32Array(buffer);
        }
        clone() {
          return this._cloneInto();
        }
        keccak() {
          const { state32, rounds } = this;
          if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
          }
          checkRounds(rounds);
          swap32IfBE(state32);
          keccakP1600(this.stateI32, rounds);
          swap32IfBE(state32);
          this.posOut = 0;
          this.pos = 0;
        }
        update(data) {
          aexists(this);
          abytes(data);
          const { blockLen, state, state32 } = this;
          const len = data.length;
          const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
          const blockLen32 = blockLen >>> 2;
          const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
          const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
          for (let pos = 0; pos < len; ) {
            if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
              if (this.stateI32Src !== state32) {
                this.stateI32 = _i32(state32);
                this.stateI32Src = state32;
              }
              const stateI32 = this.stateI32;
              const blocks = Math.floor((len - pos) / blockLen);
              if (canBatchBI && blocks >= 2) {
                checkRounds(this.rounds);
                absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
                pos += blocks * blockLen;
                this.posOut = 0;
                continue;
              }
              for (let i = 0, o = pos / 4; i < blockLen32; i++)
                stateI32[i] ^= dataI32[o + i];
              pos += blockLen;
              this.pos = blockLen;
              this.keccak();
              continue;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            for (let i = 0; i < take; i++)
              state[this.pos++] ^= data[pos++];
            if (this.pos === blockLen)
              this.keccak();
          }
          return this;
        }
        finish() {
          if (this.finished)
            return;
          this.finished = true;
          const { state, suffix, pos, blockLen } = this;
          state[pos] ^= suffix;
          if ((suffix & 128) !== 0 && pos === blockLen - 1)
            this.keccak();
          state[blockLen - 1] ^= 128;
          this.keccak();
        }
        writeInto(out, length) {
          aexists(this, false);
          abytes(out);
          this.finish();
          const bufferOut = this.state;
          const { blockLen } = this;
          for (let pos = 0, len = length ?? out.length; pos < len; ) {
            if (this.posOut >= blockLen)
              this.keccak();
            const take = Math.min(blockLen - this.posOut, len - pos);
            setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
            this.posOut += take;
            pos += take;
          }
          return out;
        }
        xofInto(out) {
          if (!this.enableXOF)
            throw new Error("XOF is not enabled");
          return this.writeInto(out);
        }
        xof(bytes) {
          return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
        }
        digestInto(out) {
          aoutput(out, this);
          if (this.finished)
            throw new Error("digest() was already called");
          this.writeInto(out, this.outputLen);
          this.destroy();
        }
        digest() {
          aexists(this);
          return _digestOutput(this);
        }
        destroy() {
          this.destroyed = true;
          this.state.fill(0);
        }
        _cloneInto(to) {
          const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
          to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
          to.blockLen = blockLen;
          to.state32.set(this.state32);
          to.pos = this.pos;
          to.posOut = this.posOut;
          to.finished = this.finished;
          to.rounds = rounds;
          to.suffix = suffix;
          to.outputLen = outputLen;
          to.enableXOF = enableXOF;
          to.canXOF = this.canXOF;
          to.destroyed = this.destroyed;
          return to;
        }
      };
      KeccakFixed = class _KeccakFixed {
        state;
        pos = 0;
        posOut = 0;
        finished = false;
        state32;
        stateI32;
        destroyed = false;
        blockLen;
        suffix;
        outputLen;
        canXOF = false;
        constructor(blockLen, suffix, outputLen) {
          this.blockLen = blockLen;
          this.suffix = suffix;
          this.outputLen = outputLen;
          const buffer = new ArrayBuffer(200);
          this.state = new Uint8Array(buffer);
          this.state32 = new Uint32Array(buffer);
          this.stateI32 = new Int32Array(buffer);
        }
        clone() {
          return this._cloneInto();
        }
        keccak() {
          const { state32 } = this;
          swap32IfBE(state32);
          keccakP1600(this.stateI32, 24);
          swap32IfBE(state32);
          this.posOut = 0;
          this.pos = 0;
        }
        update(data) {
          aexists(this);
          abytes(data);
          const { blockLen, state, stateI32 } = this;
          const len = data.length;
          const blockLen32 = blockLen >>> 2;
          const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
          for (let pos = 0; pos < len; ) {
            if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
              const blocks = Math.floor((len - pos) / blockLen);
              if (isLE && blocks >= 2) {
                absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
                pos += blocks * blockLen;
                this.posOut = 0;
                continue;
              }
              for (let i = 0, o = pos / 4; i < blockLen32; i++)
                stateI32[i] ^= dataI32[o + i];
              pos += blockLen;
              this.keccak();
              continue;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            for (let i = 0; i < take; i++)
              state[this.pos++] ^= data[pos++];
            if (this.pos === blockLen)
              this.keccak();
          }
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          this.finished = true;
          const { state, suffix, pos, blockLen, outputLen } = this;
          state[pos] ^= suffix;
          state[blockLen - 1] ^= 128;
          this.keccak();
          for (let i = 0; i < outputLen; i++)
            out[i] = state[i];
          this.destroy();
        }
        digest() {
          aexists(this);
          const out = new Uint8Array(this.outputLen);
          this.digestInto(out);
          return out;
        }
        destroy() {
          this.destroyed = true;
          this.state.fill(0);
        }
        _cloneInto(to) {
          const { blockLen, suffix, outputLen } = this;
          to ||= new _KeccakFixed(blockLen, suffix, outputLen);
          to.blockLen = blockLen;
          to.state32.set(this.state32);
          to.pos = this.pos;
          to.posOut = this.posOut;
          to.finished = this.finished;
          to.suffix = suffix;
          to.outputLen = outputLen;
          to.destroyed = this.destroyed;
          return to;
        }
      };
      genKeccak = (suffix, blockLen, outputLen, info) => {
        const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
        const buf = new ArrayBuffer(200);
        const sharedState = new Uint8Array(buf);
        const sharedState32 = new Uint32Array(buf);
        const sharedStateI32 = new Int32Array(buf);
        let busy = false;
        const hashOneShot = (input, len) => {
          const shared = !busy;
          const b = shared ? buf : new ArrayBuffer(200);
          const state = shared ? sharedState : new Uint8Array(b);
          const state32 = shared ? sharedState32 : new Uint32Array(b);
          const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
          if (shared)
            busy = true;
          try {
            return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
          } finally {
            for (let i = 0; i < 50; i++)
              stateI32[i] = 0;
            if (shared)
              busy = false;
          }
        };
        return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
      };
      sha3_256 = /* @__PURE__ */ genKeccak(
        6,
        136,
        32,
        /* @__PURE__ */ oidNist(8)
      );
      genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
        opts = checkOpts({}, opts, "opts", ["dkLen"]);
        return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
      }, info);
      shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));
    }
  });

  // node_modules/@noble/post-quantum/utils.js
  function aobject3(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function equalBytes(a, b) {
    a = abytes(a);
    b = abytes(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function copyBytes2(bytes) {
    return new Uint8Array(abytes(bytes));
  }
  function validateOpts2(opts) {
    if (isBytes(opts))
      throw new TypeError('"opts" expected object, got Uint8Array');
    if (ArrayBuffer.isView(opts))
      throw new TypeError('"opts" expected object, got ArrayBuffer view');
    aobject3(opts, "opts");
  }
  function getOwnOption(opts, key) {
    if (hasOwn3(opts, key))
      return opts[key];
    if (!(key in opts))
      return void 0;
    for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
      if (!hasOwn3(p, key))
        continue;
      if (p === Object.prototype)
        return void 0;
      throw new TypeError(`"${key}" option must be an own property`);
    }
    return void 0;
  }
  function checkOptKeys(opts, allowed) {
    validateOpts2(opts);
    for (const k of Object.keys(opts)) {
      if (allowed.includes(k))
        continue;
      if (opts[k] === void 0)
        continue;
      throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
    }
    const normalized = /* @__PURE__ */ Object.create(null);
    for (const k of allowed) {
      const v = getOwnOption(opts, k);
      if (v !== void 0)
        normalized[k] = v;
    }
    return Object.freeze(normalized);
  }
  function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    return normalized;
  }
  function validateSigOpts2(opts, allowed = SIG_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
      abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
    return normalized;
  }
  function splitCoder(label, ...lengths) {
    const getLength = (c) => typeof c === "number" ? c : c.bytesLen;
    for (let i = 0; i < lengths.length; i++)
      anumber(getLength(lengths[i]), `lengths[${i}]`);
    const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
    return {
      bytesLen,
      encode: (bufs) => {
        const res = new Uint8Array(bytesLen);
        for (let i = 0, pos = 0; i < lengths.length; i++) {
          const c = lengths[i];
          const l = getLength(c);
          const b = typeof c === "number" ? bufs[i] : c.encode(bufs[i]);
          abytes(b, l, label);
          res.set(b, pos);
          if (typeof c !== "number")
            b.fill(0);
          pos += l;
        }
        return res;
      },
      decode: (buf) => {
        abytes(buf, bytesLen, label);
        const res = [];
        for (const c of lengths) {
          const l = getLength(c);
          const b = buf.subarray(0, l);
          res.push(typeof c === "number" ? b : c.decode(b));
          buf = buf.subarray(l);
        }
        return res;
      }
    };
  }
  function cleanBytes(...list) {
    for (const t of list) {
      if (Array.isArray(t))
        for (const b of t)
          b.fill(0);
      else
        t.fill(0);
    }
  }
  function getMask(bits) {
    anumber(bits, "bits");
    if (bits > 32)
      throw new RangeError('"bits" expected <= 32, got ' + bits);
    return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
  }
  function getMessage(msg, ctx = EMPTY) {
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
  }
  function checkHash(hash, requiredStrength = 0) {
    if (typeof hash !== "function" || typeof hash.create !== "function")
      throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
    ahash(hash);
    anumber(requiredStrength, "requiredStrength");
    const oid = hash.oid;
    abytes(oid, void 0, "hash.oid");
    if (!equalBytes(oid.subarray(0, 10), oidNistP))
      throw new Error('"hash.oid" is invalid: expected NIST hash');
    const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
    if (xofLen !== void 0 && hash.outputLen !== xofLen) {
      throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
    }
    const collisionResistance = hash.outputLen * 8 / 2;
    if (requiredStrength > collisionResistance) {
      throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
    }
  }
  function getMessagePrehash(hash, msg, ctx = EMPTY) {
    checkHash(hash);
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    const { outputLen, oid } = hash;
    const hashed = abytes(hash(msg), outputLen, "hash(msg)");
    return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
  }
  function astring2(value, title = "") {
    if (typeof value !== "string") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected string, got type=" + typeof value);
    }
    return value;
  }
  var abytesDoc, randomBytes3, hasOwn3, VER_OPT_KEYS, SIG_OPT_KEYS, EMPTY, oidNistP, XOF_OID_OUTPUT_LEN;
  var init_utils3 = __esm({
    "node_modules/@noble/post-quantum/utils.js"() {
      init_utils();
      abytesDoc = abytes;
      randomBytes3 = randomBytes;
      hasOwn3 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
      VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
        "context"
      ]);
      SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
        "context",
        "extraEntropy"
      ]);
      EMPTY = /* @__PURE__ */ Uint8Array.of();
      oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
      XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
        "060960864801650304020b": 32,
        // id-shake128, SHAKE128(M, 256)
        "060960864801650304020c": 64
        // id-shake256, SHAKE256(M, 512)
      }))();
    }
  });

  // node_modules/@noble/post-quantum/ml-kem.js
  var ml_kem_exports = {};
  __export(ml_kem_exports, {
    PARAMS: () => PARAMS,
    __tests: () => __tests,
    ml_kem1024: () => ml_kem1024,
    ml_kem512: () => ml_kem512,
    ml_kem768: () => ml_kem768
  });
  function nttForward(a, off) {
    const { zetasMont } = NTT_TABLES;
    let k = 0;
    for (let len = 128; len >= 8; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N; start += step) {
        const z0 = zetasMont[++k], k1 = k << 1;
        const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const p2 = Math.imul(x2, z0);
          const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          const p3 = Math.imul(x3, z0);
          const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const q1 = Math.imul(y1, z1);
          const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
          const q3 = Math.imul(y3, z2);
          const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N / len;
    }
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[++k], j = off + start;
      const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
      const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      a[j] = x0 + t0 | 0;
      a[j + 2] = x0 - t0 | 0;
      const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      a[j + 1] = x1 + t1 | 0;
      a[j + 3] = x1 - t1 | 0;
    }
  }
  function nttInverse(a, off) {
    const { zetasMont, z1fMont } = NTT_TABLES;
    let k = 127;
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[k--], j = off + start;
      const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
      a[j] = x0 + x2 | 0;
      a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
      a[j + 1] = x1 + x3 | 0;
      a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    }
    for (let len = 4; len <= 16; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
          const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
          const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
          a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
          a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        }
      }
    }
    const zL = zetasMont[3], zR = zetasMont[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
      const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
      const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
      a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
      const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
      a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
      const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
      a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
      const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
      a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
    }
  }
  function pack12(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 3;
      const t0 = p[j], t1 = p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 4;
      out[o + 2] = t1 >> 4;
    }
  }
  function unpack12(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
      out[j] = d0 + (d0 >> 31 & Q);
      out[j + 1] = d1 + (d1 >> 31 & Q);
    }
  }
  function unpack12Checked(out, outOff, src, srcOff, fn) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
      if (t0 >= Q || t1 >= Q)
        throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
      out[j] = t0;
      out[j + 1] = t1;
    }
  }
  function compressPack1(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i;
      const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
      out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
    }
  }
  function unpackDecompress1(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i;
      const b0 = src[o];
      out[j] = -(b0 & 1) & 1665;
      out[j + 1] = -(b0 >> 1 & 1) & 1665;
      out[j + 2] = -(b0 >> 2 & 1) & 1665;
      out[j + 3] = -(b0 >> 3 & 1) & 1665;
      out[j + 4] = -(b0 >> 4 & 1) & 1665;
      out[j + 5] = -(b0 >> 5 & 1) & 1665;
      out[j + 6] = -(b0 >> 6 & 1) & 1665;
      out[j + 7] = -(b0 >> 7) & 1665;
    }
  }
  function compressPack4(out, outOff, p) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = outOff + i;
      const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackDecompress4(out, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = srcOff + i;
      const b0 = src[o];
      out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
      out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
    }
  }
  function compressPack5(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 5;
      const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
      out[o] = t0 | t1 << 5;
      out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
      out[o + 2] = t3 >> 1 | t4 << 4;
      out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
      out[o + 4] = t6 >> 2 | t7 << 3;
    }
  }
  function unpackDecompress5(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
      out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
      out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
      out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
      out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
      out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
      out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
      out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
    }
  }
  function compress10(x) {
    const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
  }
  function compressPack10(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackDecompress10(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
      out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
      out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
      out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
    }
  }
  function compress11(x) {
    const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
  }
  function compressPack11(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 11;
      const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 3;
      out[o + 2] = t1 >> 5 | t2 << 6;
      out[o + 3] = t2 >> 2;
      out[o + 4] = t2 >> 10 | t3 << 1;
      out[o + 5] = t3 >> 7 | t4 << 4;
      out[o + 6] = t4 >> 4 | t5 << 7;
      out[o + 7] = t5 >> 1;
      out[o + 8] = t5 >> 9 | t6 << 2;
      out[o + 9] = t6 >> 6 | t7 << 5;
      out[o + 10] = t7 >> 3;
    }
  }
  function unpackDecompress11(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i * 11;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
      out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
      out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
      out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
      out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
      out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
      out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
      out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
      out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
    }
  }
  function barrettCanon(v) {
    const q = Math.imul(v, 20159) + 33554432 >> 26;
    const r = v - Math.imul(q, Q) | 0;
    return r + (r >> 31 & Q) | 0;
  }
  function barrettLarge(v) {
    const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
    const r1 = v - Math.imul(q1, Q) | 0;
    const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
    return r1 - Math.imul(q2, Q) | 0;
  }
  function canonModQ(v) {
    const r = barrettLarge(v);
    return r + (r >> 31 & Q) | 0;
  }
  function baseMulAccum(acc, a, aOff, b, bOff) {
    const { gammasMont } = NTT_TABLES;
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[aOff + i2];
      const a1 = a[aOff + i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      const p1 = Math.imul(a1, b1);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function precomputeBaseMulG(vec, outG, K) {
    const { gammasMont } = NTT_TABLES;
    for (let j = 0; j < K; j++) {
      const vOff = j * N;
      const gOff = j * 128;
      for (let i = 0; i < 128; i++) {
        const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
        outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[i2];
      const a1 = a[i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function baseMulDotG(out, a, aBase, b, bG, K) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      let c0 = 0;
      let c1 = 0;
      for (let j = 0; j < K; j++) {
        const aj = aBase + j * N + i2;
        const bj = j * N + i2;
        const a0 = a[aj];
        const a1 = a[aj + 1];
        const b0 = b[bj];
        const b1 = b[bj + 1];
        c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
        c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
      }
      out[i2] = barrettLarge(c0);
      out[i2 + 1] = barrettLarge(c1);
    }
  }
  function reducePolyForINTT(acc) {
    for (let i = 0; i < N; i++)
      acc[i] = barrettLarge(acc[i]);
  }
  function newSponge() {
    const b = new Uint8Array(200);
    return { b, w: new Uint32Array(b.buffer) };
  }
  function permute(s) {
    swap32IfBE(s.w);
    keccakP(s.w);
    swap32IfBE(s.w);
  }
  function hashG33(s, seed, k, out) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = k;
    b[33] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function hashG64(s, m, h, out) {
    const { b } = s;
    b.fill(0);
    b.set(m, 0);
    b.set(h, 32);
    b[64] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function sampleNTT(s, out, off, rho, x, y) {
    const { b } = s;
    b.fill(0);
    b.set(rho, 0);
    b[32] = x;
    b[33] = y;
    b[34] = 31;
    b[167] = 128;
    let j = 0;
    while (j < N) {
      permute(s);
      let i = 0;
      for (; i < 168 && j < N - 1; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        const d2 = b1 >> 4 | b2 << 4;
        out[off + j] = d1;
        j += d1 - Q >>> 31;
        out[off + j] = d2;
        j += d2 - Q >>> 31;
      }
      for (; i < 168 && j < N; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        if (d1 < Q) {
          out[off + j++] = d1;
          break;
        }
        const d2 = b1 >> 4 | b2 << 4;
        if (d2 < Q)
          out[off + j++] = d2;
      }
    }
  }
  function cbd2(out, off, buf) {
    for (let i = 0; i < 32; i++) {
      const o = i << 2, j = off + (i << 3);
      const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
      const d = (t & 1431655765) + (t >>> 1 & 1431655765);
      out[j] = (d & 3) - (d >>> 2 & 3);
      out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
      out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
      out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
      out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
      out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
      out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
      out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
    }
  }
  function cbd3(out, off, buf) {
    for (let i = 0; i < 64; i++) {
      const o = i * 3, j = off + (i << 2);
      const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16;
      const d = (t & 2396745) + (t >>> 1 & 2396745) + (t >>> 2 & 2396745);
      out[j] = (d & 7) - (d >>> 3 & 7);
      out[j + 1] = (d >>> 6 & 7) - (d >>> 9 & 7);
      out[j + 2] = (d >>> 12 & 7) - (d >>> 15 & 7);
      out[j + 3] = (d >>> 18 & 7) - (d >>> 21 & 7);
    }
  }
  function sampleCBD2(s, out, off, seed, nonce) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = nonce;
    b[33] = 31;
    b[135] = 128;
    permute(s);
    cbd2(out, off, b);
  }
  function sampleCBD3(s, out, off, seed, nonce, buf192) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = nonce;
    b[33] = 31;
    b[135] = 128;
    permute(s);
    const prf = buf192;
    prf.set(b.subarray(0, 136), 0);
    permute(s);
    prf.set(b.subarray(0, 56), 136);
    cbd3(out, off, prf);
  }
  function selectKey(cipherText, cipherText2, Khat, Kbar) {
    let diff = 0;
    for (let i = 0; i < cipherText.length; i++)
      diff |= cipherText[i] ^ cipherText2[i];
    const mask = diff - 1 >> 31 & 255;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++)
      out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
    return out;
  }
  function createKyber(params, coders) {
    const { K, ETA1, du, dv } = params;
    const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
    const dkPkeLen = 384 * K;
    const pkLen = dkPkeLen + 32;
    const skLen = 2 * dkPkeLen + 96;
    const duBytes = 32 * du;
    const dvBytes = 32 * dv;
    const ctLen = K * duBytes + dvBytes;
    const msgLen = 32;
    const seedLen = 64;
    const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
      const rHat = new Int32Array(K * N);
      const rHatG = new Int32Array(K * 128);
      const tmp = new Int32Array(N);
      const polyE = new Int32Array(N);
      const polyA = A === null ? new Int32Array(N) : null;
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      try {
        for (let i = 0; i < K; i++) {
          cbd1(sponge, rHat, i * N, seed, i, buf192);
          nttForward(rHat, i * N);
        }
        precomputeBaseMulG(rHat, rHatG, K);
        const cipherText = new Uint8Array(ctLen);
        for (let i = 0; i < K; i++) {
          if (A !== null) {
            baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
          } else {
            tmp.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, i, j);
              baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
            }
            reducePolyForINTT(tmp);
          }
          nttInverse(tmp, 0);
          sampleCBD2(sponge, polyE, 0, seed, K + i);
          for (let m = 0; m < N; m++)
            tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
          cPackU(cipherText, i * duBytes, tmp);
        }
        baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, 2 * K);
        for (let m = 0; m < N; m++)
          tmp[m] = tmp[m] + polyE[m] | 0;
        unpackDecompress1(polyE, msg, 0);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackV(cipherText, K * duBytes, tmp);
        return cipherText;
      } finally {
        rHat.fill(0);
        rHatG.fill(0);
        tmp.fill(0);
        polyE.fill(0);
        if (polyA !== null)
          polyA.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
      }
    };
    const decryptCore = (cipherText, privateKey) => {
      const tmp = new Int32Array(N);
      const polyU = new Int32Array(N);
      const polyS = new Int32Array(N);
      try {
        for (let i = 0; i < K; i++) {
          uDecompU(polyU, cipherText, i * duBytes);
          nttForward(polyU, 0);
          unpack12(polyS, 0, privateKey, i * 384);
          baseMulAccum(tmp, polyS, 0, polyU, 0);
        }
        reducePolyForINTT(tmp);
        nttInverse(tmp, 0);
        uDecompV(polyU, cipherText, K * duBytes);
        for (let m = 0; m < N; m++)
          polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
        const msg = new Uint8Array(msgLen);
        compressPack1(msg, 0, polyU);
        return msg;
      } finally {
        tmp.fill(0);
        polyU.fill(0);
        polyS.fill(0);
      }
    };
    const kemLengths = Object.freeze({
      secretKey: skLen,
      publicKey: pkLen,
      cipherText: ctLen,
      seed: seedLen,
      msg: msgLen,
      msgRand: msgLen
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-kem" }),
      lengths: kemLengths,
      keygen: (seed) => {
        const ownSeed = seed === void 0;
        const s = ownSeed ? randomBytes3(seedLen) : seed;
        const sponge = newSponge();
        const seedHash = new Uint8Array(64);
        const sHat = new Int32Array(K * N);
        const sHatG = new Int32Array(K * 128);
        const polyE = new Int32Array(N);
        const polyA = new Int32Array(N);
        const acc = new Int32Array(N);
        const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
        let publicKeyHash;
        try {
          abytesDoc(s, seedLen, "seed");
          hashG33(sponge, s.subarray(0, 32), K, seedHash);
          const rho = seedHash.subarray(0, 32);
          const sigma = seedHash.subarray(32, 64);
          const publicKey = new Uint8Array(pkLen);
          const secretKey = new Uint8Array(skLen);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, sHat, i * N, sigma, i, buf192);
            nttForward(sHat, i * N);
            const base = i * N;
            for (let m = 0; m < N; m++)
              sHat[base + m] = barrettCanon(sHat[base + m]);
            pack12(secretKey, i * 384, sHat, base);
          }
          precomputeBaseMulG(sHat, sHatG, K);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, polyE, 0, sigma, K + i, buf192);
            nttForward(polyE, 0);
            acc.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, j, i);
              baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
            }
            for (let m = 0; m < N; m++)
              acc[m] = canonModQ(acc[m] + polyE[m] | 0);
            pack12(publicKey, i * 384, acc, 0);
          }
          publicKey.set(rho, dkPkeLen);
          publicKeyHash = sha3_256(publicKey);
          secretKey.set(publicKey, dkPkeLen);
          secretKey.set(publicKeyHash, dkPkeLen + pkLen);
          secretKey.set(s.subarray(32, 64), skLen - 32);
          return { publicKey, secretKey };
        } finally {
          sponge.b.fill(0);
          seedHash.fill(0);
          sHat.fill(0);
          sHatG.fill(0);
          polyE.fill(0);
          polyA.fill(0);
          acc.fill(0);
          if (buf192 !== void 0)
            buf192.fill(0);
          if (publicKeyHash !== void 0)
            publicKeyHash.fill(0);
          if (ownSeed)
            s.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
      },
      encapsulate: (publicKey, msg) => {
        const ownMsg = msg === void 0;
        const m = ownMsg ? randomBytes3(msgLen) : msg;
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        try {
          publicKey = copyBytes2(abytesDoc(publicKey, pkLen, "publicKey"));
          abytesDoc(m, msgLen, "message");
          for (let i = 0; i < K; i++)
            unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
          hashG64(sponge, m, sha3_256(publicKey), kr);
          const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
          return {
            cipherText,
            sharedSecret: copyBytes2(kr.subarray(0, 32))
          };
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (ownMsg)
            m.fill(0);
        }
      },
      decapsulate: (cipherText, secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
        const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
        const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
        if (!equalBytes(sha3_256(ek), storedHash))
          throw new Error("invalid secretKey: hash check failed");
        const z = secretKey.subarray(skLen - 32, skLen);
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        let msg;
        let cipherText2;
        let Kbar;
        try {
          msg = decryptCore(cipherText, secretKey);
          hashG64(sponge, msg, storedHash, kr);
          for (let i = 0; i < K; i++)
            unpack12(tHat, i * N, ek, i * 384);
          cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
          Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
          return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (msg !== void 0)
            msg.fill(0);
          if (cipherText2 !== void 0)
            cipherText2.fill(0);
          if (Kbar !== void 0)
            Kbar.fill(0);
        }
      },
      /**
       * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
       * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
       * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
       */
      prepare: (publicKey) => {
        abytesDoc(publicKey, pkLen, "publicKey");
        const ek = copyBytes2(publicKey);
        const tHat = new Int32Array(K * N);
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
        const publicKeyHash = sha3_256(ek);
        const A = new Int32Array(K * K * N);
        const rho = ek.subarray(dkPkeLen);
        const prepSponge = newSponge();
        try {
          for (let i = 0; i < K; i++)
            for (let j = 0; j < K; j++)
              sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
        } finally {
          prepSponge.b.fill(0);
        }
        let cleaned = false;
        return Object.freeze({
          publicKey: ek,
          encapsulate: (msg) => {
            if (cleaned)
              throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
            const ownMsg = msg === void 0;
            const m = ownMsg ? randomBytes3(msgLen) : msg;
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            try {
              abytesDoc(m, msgLen, "message");
              hashG64(sponge, m, publicKeyHash, kr);
              const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
              return {
                cipherText,
                sharedSecret: copyBytes2(kr.subarray(0, 32))
              };
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (ownMsg)
                m.fill(0);
            }
          },
          decapsulate: (cipherText, secretKey) => {
            if (cleaned)
              throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
            abytesDoc(secretKey, skLen, "secretKey");
            cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
            const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
            const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
            if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
              throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
            const z = secretKey.subarray(skLen - 32, skLen);
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            let msg;
            let cipherText2;
            let Kbar;
            try {
              msg = decryptCore(cipherText, secretKey);
              hashG64(sponge, msg, publicKeyHash, kr);
              cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
              Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
              return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (msg !== void 0)
                msg.fill(0);
              if (cipherText2 !== void 0)
                cipherText2.fill(0);
              if (Kbar !== void 0)
                Kbar.fill(0);
            }
          },
          clean: () => {
            if (!cleaned) {
              tHat.fill(0);
              A.fill(0);
              cleaned = true;
            }
          }
        });
      }
    });
  }
  var N, Q, Q_HALF, F, ROOT_OF_UNITY, QINV, F_MONT, PARAMS, NTT_TABLES, ml_kem512, ml_kem768, ml_kem1024, __tests;
  var init_ml_kem = __esm({
    "node_modules/@noble/post-quantum/ml-kem.js"() {
      init_sha3();
      init_utils();
      init_utils3();
      N = 256;
      Q = 3329;
      Q_HALF = 1664;
      F = 3303;
      ROOT_OF_UNITY = 17;
      QINV = -3327;
      F_MONT = 512;
      PARAMS = /* @__PURE__ */ (() => Object.freeze({
        512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
        768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
        1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
      }))();
      NTT_TABLES = /* @__PURE__ */ (() => {
        const cmodQ = (x) => {
          const r = (x % Q + Q) % Q;
          return r > Q_HALF ? r - Q : r;
        };
        const pows = new Uint16Array(128);
        let p = 1;
        for (let i = 0; i < 128; i++) {
          pows[i] = p;
          p = p * ROOT_OF_UNITY % Q;
        }
        const zetasMont = new Int16Array(128);
        let z1 = 0;
        for (let i = 0; i < 128; i++) {
          let brv = 0;
          for (let b = 0, x = i; b < 7; b++, x >>= 1)
            brv = brv << 1 | x & 1;
          const z = pows[brv];
          if (i === 1)
            z1 = z;
          zetasMont[i] = cmodQ(z * 65536);
        }
        const gammasMont = new Int16Array(128);
        for (let i = 0; i < 128; i++) {
          const zm = zetasMont[64 + (i >> 1)];
          gammasMont[i] = i & 1 ? -zm : zm;
        }
        const z1fMont = cmodQ(z1 * F * 65536);
        return { zetasMont, gammasMont, z1fMont };
      })();
      ml_kem512 = /* @__PURE__ */ (() => createKyber(PARAMS[512], {
        cPackU: compressPack10,
        uDecompU: unpackDecompress10,
        cPackV: compressPack4,
        uDecompV: unpackDecompress4,
        cbd1: sampleCBD3
      }))();
      ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
        cPackU: compressPack10,
        uDecompU: unpackDecompress10,
        cPackV: compressPack4,
        uDecompV: unpackDecompress4,
        cbd1: sampleCBD2
      }))();
      ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
        cPackU: compressPack11,
        uDecompU: unpackDecompress11,
        cPackV: compressPack5,
        uDecompV: unpackDecompress5,
        cbd1: sampleCBD2
      }))();
      __tests = /* @__PURE__ */ (() => Object.freeze({
        Compress_d: (x, d) => {
          if (d < 1 || d > 11)
            throw new Error(`Compress_d: expected d in [1..11], got ${d}`);
          return (((x << d) + Q_HALF) / Q | 0) & getMask(d);
        },
        Decompress_d: (y, d) => {
          if (d < 1 || d > 11)
            throw new Error(`Decompress_d: expected d in [1..11], got ${d}`);
          return Math.imul(y, Q) + (1 << d - 1) >>> d;
        },
        ByteEncode_d: (F_, d) => {
          if (d < 1 || d > 12)
            throw new Error(`ByteEncode_d: expected d in [1..12], got ${d}`);
          if (F_.length !== N)
            throw new Error(`ByteEncode_d: expected ${N} coeffs, got ${F_.length}`);
          const out = new Uint8Array(N * d / 8);
          let bitPos = 0;
          for (let i = 0; i < N; i++) {
            const v = F_[i];
            for (let b = 0; b < d; b++, bitPos++) {
              if (v >>> b & 1)
                out[bitPos >> 3] |= 1 << (bitPos & 7);
            }
          }
          return out;
        },
        ByteDecode_d: (B, d) => {
          if (d < 1 || d > 12)
            throw new Error(`ByteDecode_d: expected d in [1..12], got ${d}`);
          abytesDoc(B, N * d / 8, "B");
          const out = new Uint16Array(N);
          let bitPos = 0;
          for (let i = 0; i < N; i++) {
            let v = 0;
            for (let b = 0; b < d; b++, bitPos++) {
              if (B[bitPos >> 3] >>> (bitPos & 7) & 1)
                v |= 1 << b;
            }
            out[i] = d === 12 && v >= Q ? v - Q : v;
          }
          return out;
        },
        NTT: (f) => {
          const p = Int32Array.from(f);
          nttForward(p, 0);
          const out = new Uint16Array(N);
          for (let i = 0; i < N; i++)
            out[i] = barrettCanon(p[i]);
          return out;
        },
        NTT_inv: (fHat) => {
          const p = Int32Array.from(fHat);
          nttInverse(p, 0);
          const out = new Uint16Array(N);
          for (let i = 0; i < N; i++)
            out[i] = barrettCanon(p[i]);
          return out;
        },
        MultiplyNTTs: (fHat, gHat) => {
          const a = Int32Array.from(fHat);
          const b = Int32Array.from(gHat);
          const acc = new Int32Array(N);
          baseMulAccum(acc, a, 0, b, 0);
          const out = new Uint16Array(N);
          for (let i = 0; i < N; i++)
            out[i] = canonModQ(acc[i]);
          return out;
        },
        SamplePolyCBD: (B, eta) => {
          abytesDoc(B, 64 * eta, "B");
          const p = new Int32Array(N);
          if (eta === 2)
            cbd2(p, 0, B);
          else if (eta === 3)
            cbd3(p, 0, B);
          else {
            let bitPos = 0;
            for (let i = 0; i < N; i++) {
              let x = 0;
              let y = 0;
              for (let j = 0; j < eta; j++, bitPos++)
                x += B[bitPos >> 3] >>> (bitPos & 7) & 1;
              for (let j = 0; j < eta; j++, bitPos++)
                y += B[bitPos >> 3] >>> (bitPos & 7) & 1;
              p[i] = x - y;
            }
          }
          const out = new Uint16Array(N);
          for (let i = 0; i < N; i++)
            out[i] = p[i] + (p[i] >> 31 & Q);
          return out;
        },
        SampleNTT: (B) => {
          abytesDoc(B, 34, "B");
          const s = newSponge();
          const out = new Int32Array(N);
          try {
            sampleNTT(s, out, 0, B.subarray(0, 32), B[32], B[33]);
            return Uint16Array.from(out);
          } finally {
            s.b.fill(0);
          }
        },
        // Raw lazy-arithmetic kernels and packers for seam / contract tests.
        nttForward,
        nttInverse,
        baseMulAccum,
        precomputeBaseMulG,
        baseMulAccumG,
        baseMulDotG,
        reducePolyForINTT,
        barrettCanon,
        barrettLarge,
        canonModQ,
        pack12,
        unpack12,
        unpack12Checked,
        compressPack1,
        unpackDecompress1,
        compressPack4,
        unpackDecompress4,
        compressPack5,
        unpackDecompress5,
        compressPack10,
        unpackDecompress10,
        compressPack11,
        unpackDecompress11,
        newSponge,
        sampleNTT,
        cbd2,
        cbd3,
        selectKey
      }))();
    }
  });

  // node_modules/@noble/post-quantum/hybrid.js
  var hybrid_exports = {};
  __export(hybrid_exports, {
    KitchenSink_ml_kem768_x25519: () => KitchenSink_ml_kem768_x25519,
    QSF: () => QSF,
    QSF_ml_kem1024_p384: () => QSF_ml_kem1024_p384,
    QSF_ml_kem768_p256: () => QSF_ml_kem768_p256,
    _ecdhKem: () => _ecdhKem,
    combineKEMS: () => combineKEMS,
    combineSigners: () => combineSigners,
    createKitchenSink: () => createKitchenSink,
    ecSigner: () => ecSigner,
    expandSeedXof: () => expandSeedXof,
    ml_kem1024_p384: () => ml_kem1024_p384,
    ml_kem768_p256: () => ml_kem768_p256,
    ml_kem768_x25519: () => ml_kem768_x25519
  });
  function ecKeygen(curve, allowZeroKey = false) {
    const c = aobject3(curve, "curve");
    aobject3(c.lengths, "curve.lengths");
    afunction(c.keygen, "curve.keygen");
    afunction(c.getPublicKey, "curve.getPublicKey");
    abool2(allowZeroKey, "allowZeroKey");
    const lengths = curve.lengths;
    let keygen = curve.keygen;
    if (allowZeroKey) {
      if (!("getSharedSecret" in curve && "sign" in curve && "verify" in curve))
        throw new Error("allowZeroKey requires a Weierstrass curve");
      const wCurve = curve;
      const Fn = wCurve.Point.Fn;
      keygen = (seed = randomBytes3(lengths.seed)) => {
        abytes(seed, lengths.seed, "seed");
        const seedScalar = Fn.isLE ? bytesToNumberLE(seed) : bytesToNumberBE(seed);
        const secretKey = Fn.toBytes(Fn.create(seedScalar));
        return {
          secretKey,
          publicKey: curve.getPublicKey(secretKey)
        };
      };
    }
    return {
      lengths: { secretKey: lengths.secretKey, publicKey: lengths.publicKey, seed: lengths.seed },
      keygen: (seed) => {
        const keys = keygen(seed);
        const aliasesSeed = seed !== void 0 && keys.secretKey.buffer === seed.buffer;
        return {
          secretKey: aliasesSeed ? copyBytes2(keys.secretKey) : keys.secretKey,
          publicKey: keys.publicKey
        };
      },
      getPublicKey: (secretKey) => curve.getPublicKey(secretKey)
    };
  }
  function _ecdhKem(curve, allowZeroKey = false) {
    const kg = ecKeygen(curve, allowZeroKey);
    if (!curve.getSharedSecret)
      throw new Error("wrong curve");
    const hasPrefix = Object.prototype.hasOwnProperty.call(curve.lengths, "publicKeyHasPrefix") && curve.lengths.publicKeyHasPrefix === true;
    const decapsulate = (cipherText, secretKey) => {
      const res = curve.getSharedSecret(secretKey, cipherText);
      return hasPrefix ? res.subarray(1) : res;
    };
    return {
      lengths: { ...kg.lengths, msg: kg.lengths.seed, cipherText: kg.lengths.publicKey },
      keygen: kg.keygen,
      getPublicKey: kg.getPublicKey,
      encapsulate(publicKey, rand = randomBytes3(curve.lengths.seed)) {
        const seed = copyBytes2(rand);
        let ek = void 0;
        try {
          ek = kg.keygen(seed).secretKey;
          const sharedSecret = decapsulate(publicKey, ek);
          const cipherText = curve.getPublicKey(ek);
          return { sharedSecret, cipherText };
        } finally {
          cleanBytes(seed);
          if (ek)
            cleanBytes(ek);
        }
      },
      decapsulate
    };
  }
  function ecSigner(curve, allowZeroKey = false) {
    const kg = ecKeygen(curve, allowZeroKey);
    if (!curve.sign || !curve.verify)
      throw new Error("wrong curve");
    return {
      lengths: { ...kg.lengths, signature: curve.lengths.signature, signRand: 0 },
      keygen: kg.keygen,
      getPublicKey: kg.getPublicKey,
      sign: (message, secretKey, opts = {}) => {
        opts = validateSigOpts2(opts);
        if (opts.extraEntropy !== void 0)
          throw new Error("ecSigner does not support extraEntropy; use the underlying curve directly");
        if (opts.context !== void 0)
          throw new Error("ecSigner does not support context; use the underlying curve directly");
        return curve.sign(message, secretKey);
      },
      /** Verify one wrapped curve signature.
       * Requires a synchronous boolean verdict from the curve. Throws on unsupported generic opts
       * and propagates wrapped-curve errors.
       */
      verify: (signature, message, publicKey, opts = {}) => {
        opts = validateVerOpts(opts);
        if (opts.context !== void 0)
          throw new Error("ecSigner does not support context; use the underlying curve directly");
        return abool2(curve.verify(signature, message, publicKey), "curve.verify()");
      }
    };
  }
  function positiveLength(value, title) {
    const length = anumber(value, title);
    if (length === 0)
      throw new RangeError(`"${title}" expected integer greater than 0, got 0`);
    return length;
  }
  function splitLengths(lst, name) {
    const coder = splitCoder(name, ...lst.map((i) => {
      if (typeof i.lengths[name] !== "number")
        throw new Error("wrong length: " + name);
      return positiveLength(i.lengths[name], name);
    }));
    positiveLength(coder.bytesLen, name);
    return coder;
  }
  function expandSeedXof(xof) {
    return (seed, seedLen) => xof(seed, {
      dkLen: anumber(seedLen, "seedLen")
    });
  }
  function combineKeys(realSeedLen, expandSeed_, ...ck_) {
    const expandSeed = expandSeed_;
    const ck = ck_;
    const seedCoder = splitLengths(ck, "seed");
    const pkCoder = splitLengths(ck, "publicKey");
    const rootSeedLen = positiveLength(realSeedLen === void 0 ? seedCoder.bytesLen : realSeedLen, "realSeedLen");
    function expandDecapsulationKey(seed) {
      abytes(seed, rootSeedLen);
      const expandedRaw = expandSeed(seed, seedCoder.bytesLen);
      const expandedSeed = expandedRaw.buffer === seed.buffer ? copyBytes2(expandedRaw) : expandedRaw;
      const expanded = [];
      const keySecret = [];
      const secretKey = [];
      const publicKey = [];
      let ok = false;
      try {
        for (const part of seedCoder.decode(expandedSeed))
          expanded.push(copyBytes2(part));
        for (let i = 0; i < ck.length; i++) {
          const keys = ck[i].keygen(expanded[i]);
          keySecret.push(keys.secretKey);
          secretKey.push(copyBytes2(keys.secretKey));
          publicKey.push(keys.publicKey);
        }
        ok = true;
        return { secretKey, publicKey };
      } finally {
        cleanBytes(expandedSeed, expanded, keySecret);
        if (!ok)
          cleanBytes(secretKey);
      }
    }
    const keygen = (seed) => {
      const root = seed === void 0 ? randomBytes3(rootSeedLen) : copyBytes2(seed);
      let res;
      try {
        const { publicKey: pk, secretKey } = expandDecapsulationKey(root);
        try {
          res = {
            secretKey: root,
            publicKey: pkCoder.encode(pk)
          };
        } finally {
          cleanBytes(pk, secretKey);
        }
        return res;
      } finally {
        if (!res)
          cleanBytes(root);
      }
    };
    return {
      info: { lengths: { seed: rootSeedLen, publicKey: pkCoder.bytesLen, secretKey: rootSeedLen } },
      // Composite secret keys are root seeds, so public-key derivation reruns key expansion from
      // that seed instead of decoding a packed child-secret-key structure.
      getPublicKey: (secretKey) => {
        abytes(secretKey, rootSeedLen, "secretKey");
        const keys = keygen(secretKey);
        cleanBytes(keys.secretKey);
        return keys.publicKey;
      },
      keygen,
      expandDecapsulationKey,
      realSeedLen: rootSeedLen
    };
  }
  function combineKEMS(realSeedLen, realMsgLen, expandSeed, combiner, ...kems) {
    if (realSeedLen !== void 0)
      positiveLength(realSeedLen, "realSeedLen");
    if (realMsgLen !== void 0)
      positiveLength(realMsgLen, "realMsgLen");
    if (typeof expandSeed !== "function")
      throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
    if (typeof combiner !== "function")
      throw new TypeError('"combiner" expected function, got type=' + typeof combiner);
    const rawCombiner = combiner;
    const rawKems = kems;
    if (rawKems.length === 0)
      throw new RangeError("combineKEMS requires at least one KEM");
    for (let i = 0; i < rawKems.length; i++)
      validateKEM(rawKems[i], `kems[${i}]`);
    const keys = combineKeys(realSeedLen, expandSeed, ...rawKems);
    const ctCoder = splitLengths(rawKems, "cipherText");
    const pkCoder = splitLengths(rawKems, "publicKey");
    const msgCoder = splitLengths(rawKems, "msg");
    const sharedSecretLen = positiveLength(realMsgLen === void 0 ? msgCoder.bytesLen : realMsgLen, "realMsgLen");
    const lengths = Object.freeze({
      ...keys.info.lengths,
      msg: sharedSecretLen,
      msgRand: msgCoder.bytesLen,
      cipherText: ctCoder.bytesLen
    });
    const combine = (publicKeys, cipherTexts, sharedSecrets) => {
      const combined = rawCombiner(publicKeys, cipherTexts, sharedSecrets);
      try {
        return copyBytes2(abytes(combined, sharedSecretLen, "sharedSecret"));
      } catch (error) {
        if (isBytes(combined)) {
          const overlaps = (value) => combined.buffer === value.buffer && combined.byteOffset < value.byteOffset + value.byteLength && value.byteOffset < combined.byteOffset + combined.byteLength;
          const aliasesPublicInput = publicKeys.some(overlaps) || cipherTexts.some(overlaps);
          if (!aliasesPublicInput)
            cleanBytes(combined);
        }
        throw error;
      }
    };
    return Object.freeze({
      lengths,
      getPublicKey: keys.getPublicKey,
      keygen: keys.keygen,
      encapsulate(pk, randomness = randomBytes3(msgCoder.bytesLen)) {
        const pks = pkCoder.decode(pk);
        const rand = msgCoder.decode(randomness);
        const sharedSecret = [];
        const cipherText = [];
        try {
          for (let i = 0; i < rawKems.length; i++) {
            const enc = rawKems[i].encapsulate(pks[i], rand[i]);
            sharedSecret.push(enc.sharedSecret);
            cipherText.push(enc.cipherText);
          }
          const encodedCipherText = ctCoder.encode(cipherText);
          return {
            // Detach the combiner result before cleanup: a caller-provided combiner may alias one of
            // the child sharedSecret buffers, and those child buffers are zeroized immediately below.
            sharedSecret: combine(pks, cipherText, sharedSecret),
            cipherText: encodedCipherText
          };
        } finally {
          cleanBytes(sharedSecret, cipherText);
        }
      },
      decapsulate(ct, seed) {
        const cts = ctCoder.decode(ct);
        const { publicKey, secretKey } = keys.expandDecapsulationKey(seed);
        const sharedSecret = [];
        try {
          for (let i = 0; i < rawKems.length; i++)
            sharedSecret.push(rawKems[i].decapsulate(cts[i], secretKey[i]));
          return combine(publicKey, cts, sharedSecret);
        } finally {
          cleanBytes(secretKey, sharedSecret);
        }
      }
    });
  }
  function combineSigners(realSeedLen, expandSeed, ...signers) {
    if (realSeedLen !== void 0)
      positiveLength(realSeedLen, "realSeedLen");
    if (typeof expandSeed !== "function")
      throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
    const rawSigners = signers;
    if (rawSigners.length === 0)
      throw new RangeError("combineSigners requires at least one signer");
    for (let i = 0; i < rawSigners.length; i++)
      validateSigner(rawSigners[i], `signers[${i}]`);
    const keys = combineKeys(realSeedLen, expandSeed, ...rawSigners);
    const sigCoder = splitLengths(rawSigners, "signature");
    const pkCoder = splitLengths(rawSigners, "publicKey");
    return {
      lengths: { ...keys.info.lengths, signature: sigCoder.bytesLen, signRand: 0 },
      getPublicKey: keys.getPublicKey,
      keygen: keys.keygen,
      sign(message, seed, opts = {}) {
        opts = validateSigOpts2(opts);
        if (opts.extraEntropy !== void 0)
          throw new Error("combineSigners does not support extraEntropy; use the underlying signer directly");
        if (opts.context !== void 0)
          throw new Error("combineSigners does not support context; use the underlying signer directly");
        const { secretKey } = keys.expandDecapsulationKey(seed);
        try {
          const sigs = rawSigners.map((i, j) => i.sign(message, secretKey[j]));
          return sigCoder.encode(sigs);
        } finally {
          cleanBytes(secretKey);
        }
      },
      /** Verify one combined signature.
       * A failing child verify returns `false`. Throws on unsupported generic opts, wrong-length
       * aggregate signature or publicKey (matching ml-dsa / slh-dsa behavior), or a non-boolean
       * child verdict.
       */
      verify: (signature, message, publicKey, opts = {}) => {
        opts = validateVerOpts(opts);
        if (opts.context !== void 0)
          throw new Error("combineSigners does not support context; use the underlying signer directly");
        abytes(signature, void 0, "signature");
        const pks = pkCoder.decode(publicKey);
        abytes(signature, sigCoder.bytesLen, "signature");
        const sigs = sigCoder.decode(signature);
        for (let i = 0; i < rawSigners.length; i++) {
          const valid = rawSigners[i].verify(sigs[i], message, pks[i]);
          if (!abool2(valid, `signers[${i}].verify()`))
            return false;
        }
        return true;
      }
    };
  }
  function QSF(label, pqc, curveKEM, xof, kdf) {
    astring2(label, "label");
    validateKEM(pqc, "pqc");
    validateKEM(curveKEM, "curveKEM");
    if (typeof xof !== "function" || typeof xof.create !== "function")
      throw new TypeError('"xof" expected hash function, got type=' + typeof xof);
    ahash(xof);
    if (typeof kdf !== "function" || typeof kdf.create !== "function")
      throw new TypeError('"kdf" expected hash function, got type=' + typeof kdf);
    ahash(kdf);
    return combineKEMS(32, kdf.outputLen, expandSeedXof(xof), (pk, ct, ss) => kdf(concatBytes2(ss[0], ss[1], ct[1], pk[1], asciiToBytes(label))), pqc, curveKEM);
  }
  function createKitchenSink(label, pqc, curveKEM, xof, hash) {
    astring2(label, "label");
    validateKEM(pqc, "pqc");
    validateKEM(curveKEM, "curveKEM");
    if (typeof xof !== "function" || typeof xof.create !== "function")
      throw new TypeError('"xof" expected hash function, got type=' + typeof xof);
    ahash(xof);
    if (typeof hash !== "function" || typeof hash.create !== "function")
      throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
    ahash(hash);
    return combineKEMS(32, 32, expandSeedXof(xof), (pk, ct, ss) => {
      const preimage = concatBytes2(ss[0], ss[1], ct[0], pk[0], ct[1], pk[1], asciiToBytes(label));
      const len = 32;
      const ikm = concatBytes2(asciiToBytes("hybrid_prk"), preimage);
      const prk = extract(hash, ikm);
      const info = concatBytes2(numberToBytesBE(len, 2), asciiToBytes("shared_secret"), asciiToBytes(""));
      const res = expand(hash, prk, info, len);
      cleanBytes(prk, info, ikm, preimage);
      return res;
    }, pqc, curveKEM);
  }
  function nistCurveKem(curve, scalarLen, elemLen, nseed) {
    const Fn = curve.Point.Fn;
    if (!Fn)
      throw new Error("no Point.Fn");
    function rejectionSampling(seed) {
      let sk;
      for (let start = 0, end = scalarLen; ; start = end, end += scalarLen) {
        if (end > seed.length)
          throw new Error("rejection sampling failed");
        sk = Fn.fromBytes(seed.subarray(start, end), true);
        if (Fn.isValidNot0(sk))
          break;
      }
      const secretKey = Fn.toBytes(Fn.create(sk));
      const publicKey = curve.getPublicKey(secretKey, false);
      return { secretKey, publicKey };
    }
    const decapsulate = (cipherText, secretKey) => {
      const full = curve.getSharedSecret(secretKey, cipherText);
      return full.subarray(1);
    };
    return {
      lengths: {
        secretKey: scalarLen,
        publicKey: elemLen,
        seed: nseed,
        msg: nseed,
        cipherText: elemLen
      },
      keygen(seed = randomBytes3(nseed)) {
        abytes(seed, nseed, "seed");
        return rejectionSampling(seed);
      },
      getPublicKey(secretKey) {
        return curve.getPublicKey(secretKey, false);
      },
      encapsulate(publicKey, rand = randomBytes3(nseed)) {
        abytes(rand, nseed, "rand");
        let ek = void 0;
        try {
          ek = rejectionSampling(rand).secretKey;
          const sharedSecret = decapsulate(publicKey, ek);
          const cipherText = curve.getPublicKey(ek, false);
          return { sharedSecret, cipherText };
        } finally {
          if (ek)
            cleanBytes(ek);
        }
      },
      decapsulate
    };
  }
  function concreteHybridKem(label, mlkem, curve, nseed) {
    const { secretKey: scalarLen, publicKeyUncompressed: elemLen } = curve.lengths;
    if (!scalarLen || !elemLen)
      throw new Error("wrong curve");
    const curveKem = nistCurveKem(curve, scalarLen, elemLen, nseed);
    const mlkemSeedLen = 64;
    const totalSeedLen = mlkemSeedLen + nseed;
    return combineKEMS(32, 32, (seed) => {
      abytes(seed, 32);
      return shake256(seed, { dkLen: totalSeedLen });
    }, (pk, ct, ss) => sha3_256(concatBytes2(ss[0], ss[1], ct[1], pk[1], asciiToBytes(label))), mlkem, curveKem);
  }
  var validateKEM, validateSigner, QSF_ml_kem768_p256, QSF_ml_kem1024_p384, x25519kem, KitchenSink_ml_kem768_x25519, ml_kem768_x25519, ml_kem768_p256, ml_kem1024_p384;
  var init_hybrid = __esm({
    "node_modules/@noble/post-quantum/hybrid.js"() {
      init_ed25519();
      init_nist();
      init_utils2();
      init_hkdf();
      init_sha2();
      init_sha3();
      init_utils();
      init_ml_kem();
      init_utils3();
      validateKEM = (kem, title) => {
        const k = aobject3(kem, title);
        aobject3(k.lengths, `${title}.lengths`);
        afunction(k.keygen, `${title}.keygen`);
        afunction(k.getPublicKey, `${title}.getPublicKey`);
        afunction(k.encapsulate, `${title}.encapsulate`);
        afunction(k.decapsulate, `${title}.decapsulate`);
        return k;
      };
      validateSigner = (signer, title) => {
        const s = aobject3(signer, title);
        aobject3(s.lengths, `${title}.lengths`);
        afunction(s.keygen, `${title}.keygen`);
        afunction(s.getPublicKey, `${title}.getPublicKey`);
        afunction(s.sign, `${title}.sign`);
        afunction(s.verify, `${title}.verify`);
        return s;
      };
      QSF_ml_kem768_p256 = /* @__PURE__ */ (() => QSF("QSF-KEM(ML-KEM-768,P-256)-XOF(SHAKE256)-KDF(SHA3-256)", ml_kem768, _ecdhKem(p256, true), shake256, sha3_256))();
      QSF_ml_kem1024_p384 = /* @__PURE__ */ (() => QSF("QSF-KEM(ML-KEM-1024,P-384)-XOF(SHAKE256)-KDF(SHA3-256)", ml_kem1024, _ecdhKem(p384, true), shake256, sha3_256))();
      x25519kem = /* @__PURE__ */ _ecdhKem(x25519);
      KitchenSink_ml_kem768_x25519 = /* @__PURE__ */ (() => createKitchenSink("KitchenSink-KEM(ML-KEM-768,X25519)-XOF(SHAKE256)-KDF(HKDF-SHA-256)", ml_kem768, x25519kem, shake256, sha256))();
      ml_kem768_x25519 = /* @__PURE__ */ (() => combineKEMS(
        32,
        32,
        expandSeedXof(shake256),
        // Awesome label, so much escaping hell in a single line.
        (pk, ct, ss) => sha3_256(concatBytes2(ss[0], ss[1], ct[1], pk[1], asciiToBytes("\\.//^\\"))),
        ml_kem768,
        x25519kem
      ))();
      ml_kem768_p256 = /* @__PURE__ */ (() => concreteHybridKem("MLKEM768-P256", ml_kem768, p256, 128))();
      ml_kem1024_p384 = /* @__PURE__ */ (() => concreteHybridKem("MLKEM1024-P384", ml_kem1024, p384, 48))();
    }
  });

  // node_modules/@noble/post-quantum/ml-dsa.js
  var ml_dsa_exports = {};
  __export(ml_dsa_exports, {
    PARAMS: () => PARAMS2,
    __tests: () => __tests2,
    ml_dsa44: () => ml_dsa44,
    ml_dsa65: () => ml_dsa65,
    ml_dsa87: () => ml_dsa87
  });
  function validateInternalOpts(opts, allowed) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.externalMu !== void 0)
      abool(normalized.externalMu, "opts.externalMu");
    return normalized;
  }
  function nttForward2(a, off) {
    const { zetasS, zetasF } = NTT_TABLES2;
    let k = 0;
    for (let len = 128; len >= 2; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N2; start += step) {
        const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
        const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
          const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
          const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N2 / len;
    }
  }
  function nttInverse2(a, off) {
    const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
    for (let len = 1; len < 64; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
        const zP = zetasS[kp], zPF = zetasF[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
          const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
          const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0;
          a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0;
          a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
        }
      }
    }
    const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
      const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
      const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
      const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
      a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
      a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
      const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
      a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
      a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
    }
  }
  function mulNTTInto(dst, a, aOff, b) {
    const { invQ } = NTT_TABLES2;
    for (let i = 0; i < N2; i++) {
      const ai = a[aOff + i];
      const bi = b[i];
      const q = ai * bi * invQ | 0;
      dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
    }
  }
  function polyChknormCentered(p, off, B) {
    let bad = 0;
    for (let i = off; i < off + N2; i++) {
      const v = p[i];
      const m = v >> 31;
      const abs = (v ^ m) - m;
      bad |= B - 1 - abs >> 31;
    }
    return bad !== 0;
  }
  function polyCenter(p) {
    for (let c = 0; c < N2; c++) {
      let t = p[c];
      t = t + (t >> 31 & Q2) | 0;
      p[c] = t - (Q_HALF2 - t >> 31 & Q2) | 0;
    }
  }
  function power2RoundInto(t1, t0, t, s2, s2Off) {
    for (let c = 0; c < N2; c++) {
      let v = t[c] + s2[s2Off + c] | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      const r1 = v + 4095 >> D;
      t1[c] = r1;
      t0[c] = v - (r1 << D);
    }
  }
  function packT1(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackT1(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = b0 | (b1 & 3) << 8;
      out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
      out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
      out[j + 3] = b3 >> 6 | b4 << 2;
    }
  }
  function packT0(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 13;
      const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 5;
      out[o + 2] = t1 >> 3;
      out[o + 3] = t1 >> 11 | t2 << 2;
      out[o + 4] = t2 >> 6 | t3 << 7;
      out[o + 5] = t3 >> 1;
      out[o + 6] = t3 >> 9 | t4 << 4;
      out[o + 7] = t4 >> 4;
      out[o + 8] = t4 >> 12 | t5 << 1;
      out[o + 9] = t5 >> 7 | t6 << 6;
      out[o + 10] = t6 >> 2;
      out[o + 11] = t6 >> 10 | t7 << 3;
      out[o + 12] = t7 >> 5;
    }
  }
  function unpackT0(out, outOff, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = outOff + (i << 3), o = srcOff + i * 13;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
      out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
      out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
      out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
      out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
      out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
      out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
      out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
      out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
    }
  }
  function packEta2(out, outOff, p, pOff) {
    for (let i = 0; i < 32; i++) {
      const j = pOff + (i << 3), o = outOff + i * 3;
      const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
      out[o] = t0 | t1 << 3 | t2 << 6;
      out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
      out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
    }
  }
  function unpackEta2(out, outOff, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = outOff + (i << 3), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
      if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
        throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
      out[j] = 2 - t0;
      out[j + 1] = 2 - t1;
      out[j + 2] = 2 - t2;
      out[j + 3] = 2 - t3;
      out[j + 4] = 2 - t4;
      out[j + 5] = 2 - t5;
      out[j + 6] = 2 - t6;
      out[j + 7] = 2 - t7;
    }
  }
  function packEta4(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i;
      const t0 = 4 - p[j], t1 = 4 - p[j + 1];
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackEta4(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i;
      const b0 = src[o];
      const t0 = b0 & 15, t1 = b0 >> 4;
      if (t0 > 8 || t1 > 8)
        throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
      out[j] = 4 - t0;
      out[j + 1] = 4 - t1;
    }
  }
  function packZ18(out, outOff, p, pOff) {
    for (let i = 0; i < 64; i++) {
      const j = pOff + (i << 2), o = outOff + i * 9;
      const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
      out[o] = t0;
      out[o + 1] = t0 >> 8;
      out[o + 2] = t0 >> 16 | t1 << 2;
      out[o + 3] = t1 >> 6;
      out[o + 4] = t1 >> 14 | t2 << 4;
      out[o + 5] = t2 >> 4;
      out[o + 6] = t2 >> 12 | t3 << 6;
      out[o + 7] = t3 >> 2;
      out[o + 8] = t3 >> 10;
    }
  }
  function unpackZ18(out, outOff, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = outOff + (i << 2), o = srcOff + i * 9;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
      out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
      out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
      out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
      out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
    }
  }
  function packZ20(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 5;
      const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8;
      out[o + 2] = t0 >> 16 | t1 << 4;
      out[o + 3] = t1 >> 4;
      out[o + 4] = t1 >> 12;
    }
  }
  function unpackZ20(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
      out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
    }
  }
  function newSponge2() {
    const buf = new ArrayBuffer(200);
    return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
  }
  function permute2(st32) {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  }
  function shake256Absorb(sp, in1, in2, in3) {
    const { st, st32 } = sp;
    st32.fill(0);
    let pos = 0;
    const absorb = (buf) => {
      const len = buf.length;
      let i = 0;
      if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
        const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
        let w = 0;
        while (len - i >= 136) {
          for (let k = 0; k < 34; k++)
            st32[k] ^= b32[w + k];
          permute2(st32);
          w += 34;
          i += 136;
        }
      }
      while (i < len) {
        st[pos++] ^= buf[i++];
        if (pos === 136) {
          permute2(st32);
          pos = 0;
        }
      }
    };
    absorb(in1);
    if (in2)
      absorb(in2);
    if (in3)
      absorb(in3);
    st[pos] ^= 31;
    st[135] ^= 128;
    permute2(st32);
  }
  function shake256Fixed(sp, in1, in2, in3, out) {
    shake256Absorb(sp, in1, in2, in3);
    const { st, st32 } = sp;
    let pos = 0;
    const len = out.length;
    while (pos < len) {
      if (pos > 0)
        permute2(st32);
      const take = Math.min(136, len - pos);
      out.set(st.subarray(0, take), pos);
      pos += take;
    }
  }
  function expandPolyA(sp, rho, j, i, out, outOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rho, 0);
    st[32] = j;
    st[33] = i;
    st[34] = 31;
    st[167] = 128;
    let cnt = 0;
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 168 && cnt < N2; p += 3) {
        const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
        if (t < Q2)
          out[outOff + cnt++] = t;
      }
    }
  }
  function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rho, 0);
    st[32] = j;
    st[33] = i;
    st[34] = 31;
    st[167] = 128;
    let cnt = 0;
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 168 && cnt < N2; p += 3) {
        const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
        if (t < Q2) {
          acc[cnt] += t * sHat[sOff + cnt];
          cnt++;
        }
      }
    }
  }
  function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = nonce & 255;
    st[65] = nonce >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let cnt = 0;
    if (eta === 2) {
      while (cnt < N2) {
        permute2(st32);
        for (let p = 0; p < 136 && cnt < N2; p++) {
          const b = st[p];
          const t0 = b & 15;
          const t1 = b >> 4;
          if (t0 < 15)
            out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
          if (t1 < 15 && cnt < N2)
            out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
        }
      }
    } else {
      while (cnt < N2) {
        permute2(st32);
        for (let p = 0; p < 136 && cnt < N2; p++) {
          const b = st[p];
          const t0 = b & 15;
          const t1 = b >> 4;
          if (t0 < 9)
            out[outOff + cnt++] = 4 - t0;
          if (t1 < 9 && cnt < N2)
            out[outOff + cnt++] = 4 - t1;
        }
      }
    }
  }
  function sampleInBall(sp, seed, tau, out) {
    out.fill(0);
    shake256Absorb(sp, seed, null, null);
    const { st, st32 } = sp;
    let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
    let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
    let pos = 8;
    const start = N2 - tau;
    for (let i = start; i < N2; i++) {
      let b;
      do {
        if (pos >= 136) {
          permute2(st32);
          pos = 0;
        }
        b = st[pos++];
      } while (b > i);
      out[i] = out[b];
      const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
      if (i - start < 32)
        signsLo >>>= 1;
      else
        signsHi >>>= 1;
      out[b] = 1 - (bit << 1);
    }
  }
  function getRounding(GAMMA2) {
    const isGamma2_2 = GAMMA2 === GAMMA2_2;
    const ALPHA = 2 * GAMMA2;
    const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c += 2) {
          let v0 = w[wOff + c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          w[wOff + c] = v0;
          const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          w1[wOff + c] = h0;
          let v1 = w[wOff + c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          w[wOff + c + 1] = v1;
          const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          w1[wOff + c + 1] = h1;
          w1Out[w1PackOff++] = h0 | h1 << 4;
        }
      } else {
        for (let c = 0; c < N2; c += 4) {
          let v0 = w[wOff + c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          w[wOff + c] = v0;
          let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h0 ^= 43 - h0 >> 31 & h0;
          w1[wOff + c] = h0;
          let v1 = w[wOff + c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          w[wOff + c + 1] = v1;
          let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h1 ^= 43 - h1 >> 31 & h1;
          w1[wOff + c + 1] = h1;
          let v2 = w[wOff + c + 2];
          v2 = v2 + (v2 >> 31 & Q2) | 0;
          v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
          w[wOff + c + 2] = v2;
          let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h2 ^= 43 - h2 >> 31 & h2;
          w1[wOff + c + 2] = h2;
          let v3 = w[wOff + c + 3];
          v3 = v3 + (v3 >> 31 & Q2) | 0;
          v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
          w[wOff + c + 3] = v3;
          let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h3 ^= 43 - h3 >> 31 & h3;
          w1[wOff + c + 3] = h3;
          w1Out[w1PackOff++] = h0 | h1 << 6;
          w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
          w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
        }
      }
    };
    const lowBitsSub = (r0All, rOff, w, cs2) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c++) {
          let t = cs2[c];
          t = t + (t >> 31 & Q2) | 0;
          t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
          let v = w[rOff + c] - t | 0;
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          r0All[rOff + c] = a0;
        }
      } else {
        for (let c = 0; c < N2; c++) {
          let t = cs2[c];
          t = t + (t >> 31 & Q2) | 0;
          t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
          let v = w[rOff + c] - t | 0;
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
          a1 ^= 43 - a1 >> 31 & a1;
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          r0All[rOff + c] = a0;
        }
      }
    };
    const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c += 2) {
          let v0 = wApprox[c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          if (hRow[c]) {
            let a00 = v0 - Math.imul(a10, ALPHA) | 0;
            a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
            a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
          }
          let v1 = wApprox[c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          if (hRow[c + 1]) {
            let a01 = v1 - Math.imul(a11, ALPHA) | 0;
            a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
            a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
          }
          w1Out[w1PackOff++] = a10 | a11 << 4;
        }
      } else {
        const useOne = (idx) => {
          let v = wApprox[idx];
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
          a1 ^= 43 - a1 >> 31 & a1;
          if (hRow[idx]) {
            let a0 = v - Math.imul(a1, ALPHA) | 0;
            a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
            a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
          }
          return a1;
        };
        for (let c = 0; c < N2; c += 4) {
          const a0 = useOne(c);
          const a1 = useOne(c + 1);
          const a2 = useOne(c + 2);
          const a3 = useOne(c + 3);
          w1Out[w1PackOff++] = a0 | a1 << 6;
          w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
          w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
        }
      }
    };
    return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
  }
  function getDilithium(opts_) {
    const opts = opts_;
    const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
    const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
    if (![2, 4].includes(ETA))
      throw new Error("Wrong ETA");
    if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
      throw new Error("Wrong GAMMA1");
    if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
      throw new Error("Wrong GAMMA2");
    const BETA = TAU * ETA;
    const isGamma2_2 = GAMMA2 === GAMMA2_2;
    const INV_Q = 1 / Q2;
    const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
    const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
    const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
    const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
    const PK_LEN = 32 + K * 320;
    const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
    const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
    const packEta = ETA === 2 ? packEta2 : packEta4;
    const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
    const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
    const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
    const matRowMul = (w, wOff, A, aRow, z) => {
      const a0 = aRow;
      const a1 = aRow + 256;
      const a2 = aRow + 512;
      const a3 = aRow + 768;
      if (L === 7) {
        const a4 = aRow + 1024;
        const a5 = aRow + 1280;
        const a6 = aRow + 1536;
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      } else if (L === 5) {
        const a4 = aRow + 1024;
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      } else {
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      }
    };
    const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
      const { st, st32 } = sp;
      st32.fill(0);
      st.set(rhoPrime, 0);
      st[64] = kappa & 255;
      st[65] = kappa >> 8 & 255;
      st[66] = 31;
      st[135] = 128;
      let off = 0;
      for (let b = 0; b < 4; b++) {
        permute2(st32);
        maskBuf.set(st.subarray(0, 136), off);
        off += 136;
      }
      permute2(st32);
      maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
      unpackZ(out, outOff, maskBuf, 0);
    };
    const signRandBytes = 32;
    const internal = Object.freeze({
      info: Object.freeze({ type: "internal-ml-dsa" }),
      lengths: Object.freeze({
        secretKey: SK_LEN,
        publicKey: PK_LEN,
        seed: 32,
        signature: SIG_LEN,
        signRand: signRandBytes
      }),
      keygen: (seed) => {
        const seedDst = new Uint8Array(32 + 2);
        const randSeed = seed === void 0;
        if (randSeed)
          seed = randomBytes3(32);
        abytesDoc(seed, 32, "seed");
        seedDst.set(seed);
        if (randSeed)
          cleanBytes(seed);
        seedDst[32] = K;
        seedDst[33] = L;
        const sp = newSponge2();
        const seedExpanded = new Uint8Array(128);
        const s1 = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const s1Hat = new Int32Array(L * N2);
        const acc = new Float64Array(N2);
        const t = new Int32Array(N2);
        const t0 = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          shake256Fixed(sp, seedDst, null, null, seedExpanded);
          const rho = seedExpanded.subarray(0, 32);
          const rhoPrime = seedExpanded.subarray(32, 96);
          const K_ = seedExpanded.subarray(96, 128);
          for (let i = 0; i < L; i++)
            expandEta(sp, rhoPrime, i, ETA, s1, i * N2);
          for (let i = 0; i < K; i++)
            expandEta(sp, rhoPrime, L + i, ETA, s2, i * N2);
          s1Hat.set(s1);
          for (let i = 0; i < L; i++)
            nttForward2(s1Hat, i * N2);
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          const secretKey = new Uint8Array(SK_LEN);
          secretKey.set(rho, 0);
          secretKey.set(K_, 32);
          let skOff = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s1, i * N2);
          for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s2, i * N2);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              t[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(t, 0);
            power2RoundInto(t1, t0, t, s2, i * N2);
            packT1(publicKey, pkOff, t1);
            packT0(secretKey, skOff, t0);
          }
          shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
          return { publicKey, secretKey };
        } finally {
          cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
          acc.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        const rho = secretKey.subarray(0, 32);
        const sp = newSponge2();
        const s1Hat = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const acc = new Float64Array(N2);
        const tmp = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2, i * N2, secretKey, off);
          }
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(tmp, 0);
            power2RoundInto(t1, tmp, tmp, s2, i * N2);
            packT1(publicKey, pkOff, t1);
          }
          return publicKey;
        } finally {
          cleanBytes(sp.st, s1Hat, s2, tmp, t1);
          acc.fill(0);
        }
      },
      // NOTE: random is optional.
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts2(opts2, INTERNAL_SIG_OPT_KEYS);
        opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        const { extraEntropy: random, externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        const ownRnd = random === false || random === void 0;
        const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes3(signRandBytes) : random;
        abytesDoc(rnd, 32, "extraEntropy");
        const s1Hat = new Int32Array(L * N2);
        const s2Hat = new Int32Array(K * N2);
        const t0Hat = new Int32Array(K * N2);
        try {
          abytesDoc(secretKey, SK_LEN, "secretKey");
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2Hat, i * N2, secretKey, off);
            nttForward2(s2Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += 416) {
            unpackT0(t0Hat, i * N2, secretKey, off);
            nttForward2(t0Hat, i * N2);
          }
        } catch (error) {
          cleanBytes(s1Hat, s2Hat, t0Hat);
          if (ownRnd)
            cleanBytes(rnd);
          throw error;
        }
        const rho = secretKey.subarray(0, 32);
        const _K = secretKey.subarray(32, 64);
        const tr = secretKey.subarray(64, 64 + TR_BYTES);
        const sp = newSponge2();
        const A = new Int32Array(K * L * N2);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        const rhoprime = new Uint8Array(CRH_BYTES);
        const maskBuf = new Uint8Array(Z_POLY_BYTES);
        const y = new Int32Array(L * N2);
        const zNtt = new Int32Array(L * N2);
        const w = new Int32Array(K * N2);
        const w1 = new Uint8Array(K * N2);
        const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        const cTilde = new Uint8Array(C_TILDE_BYTES);
        const cHat = new Int32Array(N2);
        const zOut = new Int32Array(L * N2);
        const tmp = new Int32Array(N2);
        const r0All = new Int32Array(K * N2);
        const hintBuf = new Uint8Array(OMEGA + K);
        try {
          for (let i = 0; i < K; i++) {
            for (let j = 0; j < L; j++)
              expandPolyA(sp, rho, j, i, A, (i * L + j) * N2);
          }
          if (!externalMu)
            shake256Fixed(sp, tr, msg, null, mu);
          shake256Fixed(sp, _K, rnd, mu, rhoprime);
          if (ownRnd)
            cleanBytes(rnd);
          cTildeIn.set(mu, 0);
          main_loop: for (let kappa = 0; ; ) {
            for (let i = 0; i < L; i++, kappa++) {
              expandMask(sp, rhoprime, kappa, maskBuf, y, i * N2);
            }
            zNtt.set(y);
            for (let i = 0; i < L; i++)
              nttForward2(zNtt, i * N2);
            for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
              const wOff = i * N2;
              matRowMul(w, wOff, A, i * L * N2, zNtt);
              nttInverse2(w, wOff);
              highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
            }
            shake256Fixed(sp, cTildeIn, null, null, cTilde);
            sampleInBall(sp, cTilde, TAU, cHat);
            nttForward2(cHat, 0);
            for (let i = 0; i < L; i++) {
              const zOff = i * N2;
              mulNTTInto(tmp, s1Hat, zOff, cHat);
              nttInverse2(tmp, 0);
              polyCenter(tmp);
              for (let c = 0; c < N2; c++)
                zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
              if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
                continue main_loop;
            }
            for (let i = 0; i < K; i++) {
              const rOff = i * N2;
              mulNTTInto(tmp, s2Hat, rOff, cHat);
              nttInverse2(tmp, 0);
              lowBitsSub(r0All, rOff, w, tmp);
              if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
                continue main_loop;
            }
            let cnt = 0;
            hintBuf.fill(0);
            for (let i = 0; i < K; i++) {
              const hOff = i * N2;
              mulNTTInto(tmp, t0Hat, hOff, cHat);
              nttInverse2(tmp, 0);
              polyCenter(tmp);
              if (polyChknormCentered(tmp, 0, GAMMA2))
                continue main_loop;
              for (let c = 0; c < N2; c++) {
                const zSigned = r0All[hOff + c] + tmp[c] | 0;
                if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                  if (cnt >= OMEGA)
                    continue main_loop;
                  hintBuf[cnt++] = c;
                }
              }
              hintBuf[OMEGA + i] = cnt;
            }
            const res = new Uint8Array(SIG_LEN);
            res.set(cTilde, 0);
            let sigOff = C_TILDE_BYTES;
            for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
              packZ(res, sigOff, zOut, i * N2);
            res.set(hintBuf, sigOff);
            return res;
          }
        } finally {
          cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
          if (ownRnd)
            cleanBytes(rnd);
          if (!externalMu)
            cleanBytes(mu);
        }
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
        const { externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        abytesDoc(publicKey, PK_LEN, "publicKey");
        abytesDoc(sig, SIG_LEN, "signature");
        const sigCopy = copyBytes2(sig);
        const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
        const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
        let prevK = 0;
        for (let i = 0; i < K; i++) {
          const ki = sigCopy[hintOff + OMEGA + i];
          if (ki < prevK || ki > OMEGA)
            return false;
          for (let j = prevK + 1; j < ki; j++) {
            if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
              return false;
          }
          prevK = ki;
        }
        for (let j = prevK; j < OMEGA; j++)
          if (sigCopy[hintOff + j] !== 0)
            return false;
        const z = new Int32Array(L * N2);
        for (let i = 0; i < L; i++) {
          unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
          if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
            return false;
          nttForward2(z, i * N2);
        }
        const sp = newSponge2();
        const rho = publicKey.subarray(0, 32);
        const tr = new Uint8Array(TR_BYTES);
        shake256Fixed(sp, publicKey, null, null, tr);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        const cHat = new Int32Array(N2);
        sampleInBall(sp, cTilde, TAU, cHat);
        nttForward2(cHat, 0);
        const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        c2In.set(mu, 0);
        const acc = new Float64Array(N2);
        const wApprox = new Int32Array(N2);
        const t1Poly = new Int32Array(N2);
        const hRow = new Uint8Array(N2);
        for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
          unpackT1(t1Poly, publicKey, 32 + i * 320);
          for (let c = 0; c < N2; c++)
            t1Poly[c] <<= D;
          nttForward2(t1Poly, 0);
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, z, j * N2);
          for (let c = 0; c < N2; c++) {
            const ti = t1Poly[c];
            const ci = cHat[c];
            const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
            const sum = acc[c] - ct;
            wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(wApprox, 0);
          const hEnd = sigCopy[hintOff + OMEGA + i];
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 1;
          useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 0;
          hStart = hEnd;
        }
        const c2 = new Uint8Array(C_TILDE_BYTES);
        shake256Fixed(sp, c2In, null, null, c2);
        return equalBytes(cTilde, c2);
      }
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-dsa" }),
      internal,
      securityLevel,
      keygen: internal.keygen,
      lengths: internal.lengths,
      getPublicKey: internal.getPublicKey,
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts2(opts2);
        const M = getMessage(msg, opts2.context);
        const res = internal.sign(M, secretKey, {
          extraEntropy: opts2.extraEntropy,
          externalMu: false
        });
        cleanBytes(M);
        return res;
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateVerOpts(opts2);
        abytesDoc(sig, void 0, "signature");
        return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
      },
      prehash: (hash) => {
        checkHash(hash, securityLevel);
        const rawHash = hash;
        return Object.freeze({
          info: Object.freeze({ type: "hashml-dsa" }),
          securityLevel,
          lengths: internal.lengths,
          keygen: internal.keygen,
          getPublicKey: internal.getPublicKey,
          sign: (msg, secretKey, opts2 = {}) => {
            opts2 = validateSigOpts2(opts2);
            const M = getMessagePrehash(rawHash, msg, opts2.context);
            const res = internal.sign(M, secretKey, {
              extraEntropy: opts2.extraEntropy,
              externalMu: false
            });
            cleanBytes(M);
            return res;
          },
          verify: (sig, msg, publicKey, opts2 = {}) => {
            opts2 = validateVerOpts(opts2);
            abytesDoc(sig, void 0, "signature");
            return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
              externalMu: false
            });
          }
        });
      }
    });
  }
  var INTERNAL_SIG_OPT_KEYS, INTERNAL_VER_OPT_KEYS, N2, Q2, Q_HALF2, ROOT_OF_UNITY2, F2, F_S, D, T0_BIAS, GAMMA1_17, GAMMA1_19, GAMMA2_1, GAMMA2_2, PARAMS2, NTT_TABLES2, ml_dsa44, ml_dsa65, ml_dsa87, __tests2;
  var init_ml_dsa = __esm({
    "node_modules/@noble/post-quantum/ml-dsa.js"() {
      init_sha3();
      init_utils();
      init_utils3();
      INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
        "extraEntropy",
        "externalMu"
      ]);
      INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
      N2 = 256;
      Q2 = 8380417;
      Q_HALF2 = 4190208;
      ROOT_OF_UNITY2 = 1753;
      F2 = 8347681;
      F_S = -32736;
      D = 13;
      T0_BIAS = 4096;
      GAMMA1_17 = 131072;
      GAMMA1_19 = 524288;
      GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
      GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
      PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
        2: Object.freeze({
          K: 4,
          L: 4,
          D,
          GAMMA1: 2 ** 17,
          GAMMA2: GAMMA2_1,
          TAU: 39,
          ETA: 2,
          OMEGA: 80
        }),
        3: Object.freeze({
          K: 6,
          L: 5,
          D,
          GAMMA1: 2 ** 19,
          GAMMA2: GAMMA2_2,
          TAU: 49,
          ETA: 4,
          OMEGA: 55
        }),
        5: Object.freeze({
          K: 8,
          L: 7,
          D,
          GAMMA1: 2 ** 19,
          GAMMA2: GAMMA2_2,
          TAU: 60,
          ETA: 2,
          OMEGA: 75
        })
      }))();
      NTT_TABLES2 = /* @__PURE__ */ (() => {
        const pows = new Int32Array(N2);
        pows[0] = 1;
        for (let i = 1; i < N2; i++)
          pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
        const zetasS = new Int32Array(N2);
        const zetasF = new Float64Array(N2);
        for (let i = 0; i < N2; i++) {
          let brv = 0;
          for (let b = 0, x = i; b < 8; b++, x >>= 1)
            brv = brv << 1 | x & 1;
          const z = pows[brv];
          const zs = z > Q_HALF2 ? z - Q2 : z;
          zetasS[i] = zs;
          zetasF[i] = zs / Q2;
        }
        const z1Raw = pows[128];
        const z1fRaw = z1Raw * F2 % Q2;
        const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
        return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
      })();
      ml_dsa44 = /* @__PURE__ */ (() => getDilithium({
        ...PARAMS2[2],
        CRH_BYTES: 64,
        TR_BYTES: 64,
        C_TILDE_BYTES: 32,
        securityLevel: 128
      }))();
      ml_dsa65 = /* @__PURE__ */ (() => getDilithium({
        ...PARAMS2[3],
        CRH_BYTES: 64,
        TR_BYTES: 64,
        C_TILDE_BYTES: 48,
        securityLevel: 192
      }))();
      ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
        ...PARAMS2[5],
        CRH_BYTES: 64,
        TR_BYTES: 64,
        C_TILDE_BYTES: 64,
        securityLevel: 256
      }))();
      __tests2 = /* @__PURE__ */ (() => Object.freeze({
        nttForward: nttForward2,
        nttInverse: nttInverse2,
        mulNTTInto,
        polyCenter,
        power2RoundInto,
        getRounding
      }))();
    }
  });

  // src/noble.js
  var require_noble = __commonJS({
    "src/noble.js"(exports, module) {
      var providerNames = require_provider_names();
      var { suites } = require_suites();
      module.exports = async function noble() {
        const [hybrid, kem, dsa] = await Promise.all([
          Promise.resolve().then(() => (init_hybrid(), hybrid_exports)),
          Promise.resolve().then(() => (init_ml_kem(), ml_kem_exports)),
          Promise.resolve().then(() => (init_ml_dsa(), ml_dsa_exports))
        ]);
        function adapter(algorithm) {
          return {
            generate() {
              const seed = crypto.getRandomValues(new Uint8Array(algorithm.lengths.seed));
              return { publicKey: algorithm.keygen(seed).publicKey, privateKey: seed };
            },
            encapsulate(key) {
              const { cipherText, sharedSecret } = algorithm.encapsulate(key);
              return { ciphertext: cipherText, sharedKey: sharedSecret };
            },
            decapsulate(seed, ciphertext) {
              return algorithm.decapsulate(ciphertext, algorithm.keygen(seed).secretKey);
            },
            sign(seed, message) {
              return algorithm.sign(message, algorithm.keygen(seed).secretKey);
            },
            verify(key, message, signature) {
              return algorithm.verify(signature, message, key);
            }
          };
        }
        return {
          name: providerNames.NOBLE,
          suites: {
            [suites.XWING_10]: adapter(hybrid.ml_kem768_x25519),
            [suites.ML_KEM_768]: adapter(kem.ml_kem768),
            [suites.ML_DSA_65]: adapter(dsa.ml_dsa65)
          }
        };
      };
    }
  });
  return require_noble();
})();
/*! Bundled license information:

@noble/curves/utils.js:
@noble/curves/abstract/modular.js:
@noble/curves/abstract/curve.js:
@noble/curves/abstract/edwards.js:
@noble/curves/abstract/montgomery.js:
@noble/curves/abstract/der.js:
@noble/curves/abstract/weierstrass.js:
@noble/curves/ed25519.js:
@noble/curves/nist.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/hybrid.js:
@noble/post-quantum/ml-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
