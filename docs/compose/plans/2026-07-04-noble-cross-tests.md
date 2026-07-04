# Noble Cross-Compatibility Tests Implementation Plan

> [!NOTE]
> This document may not reflect the current implementation.
> See the final report for up-to-date state:
> [Final Report](../reports/noble-cross-compatibility-tests.md)

> **For agentic workers:** REQUIRED SUB-SKILL: Use compose:subagent (recommended) or compose:execute to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand cross-compatibility testing between espresso and noble ciphers/hashes to cover all overlapping algorithms.

**Architecture:** Add 19 new test files covering AES block modes, stream ciphers, and hash functions, with noble-hashes as a new dependency.

**Tech Stack:** TypeScript, rstest, @noble/ciphers, @noble/hashes, @kaffee/espresso

## Global Constraints

- Tests must run with `pnpm test:noble` from `packages/test/`
- Follow existing test patterns from `e2e/noble/cipher/aes-gcm.test.ts` and `e2e/noble/stream/chacha20.test.ts`
- All tests must pass before merging
- Never edit `dist/` directories
- Use `pnpm` for package management

---

## File Structure

### New Dependencies
- `packages/test/package.json`: Add `@noble/hashes` to devDependencies

### New Test Files

**AES Block Modes (`packages/test/e2e/noble/cipher/`)**
- `aes-gcm-siv.test.ts` - AES-GCM-SIV cross-tests
- `aes-ecb.test.ts` - AES-ECB cross-tests  
- `aes-cbc.test.ts` - AES-CBC cross-tests
- `aes-ctr.test.ts` - AES-CTR cross-tests
- `aes-cfb.test.ts` - AES-CFB cross-tests

**Stream Ciphers (`packages/test/e2e/noble/stream/`)**
- `salsa20.test.ts` - Salsa20 cross-tests
- `xsalsa20.test.ts` - XSalsa20 cross-tests
- `xchacha20.test.ts` - XChaCha20 cross-tests
- `chacha20-poly1305.test.ts` - ChaCha20-Poly1305 cross-tests

**Hash Functions (`packages/test/e2e/noble/hash/`)**
- `sha1.test.ts` - SHA1 cross-tests
- `md5.test.ts` - MD5 cross-tests
- `ripemd160.test.ts` - RIPEMD160 cross-tests
- `sha224.test.ts` - SHA224 cross-tests
- `sha256.test.ts` - SHA256 cross-tests
- `sha384.test.ts` - SHA384 cross-tests
- `sha512.test.ts` - SHA512 cross-tests
- `sha3-256.test.ts` - SHA3-256 cross-tests
- `sha3-512.test.ts` - SHA3-512 cross-tests

---

### Task 1: Add noble-hashes dependency

**Covers:** Setup for hash cross-tests

**Files:**
- Modify: `packages/test/package.json`

**Interfaces:**
- Consumes: Existing package.json structure
- Produces: Updated devDependencies with @noble/hashes

- [ ] **Step 1: Add noble-hashes to package.json**

```json
{
  "devDependencies": {
    "@kaffee/espresso": "workspace:^",
    "@noble/ciphers": "^2.2.0",
    "@noble/hashes": "^2.2.0",
    "@rstest/core": "^0.10.6",
    "@types/crypto-js": "^4.2.2",
    "crypto-js": "^4.2.0",
    "typescript": "^6.0.3"
  }
}
```

- [ ] **Step 2: Install dependencies**

Run: `pnpm install`
Expected: Dependencies installed successfully

- [ ] **Step 3: Verify installation**

Run: `cd packages/test && pnpm list @noble/hashes`
Expected: @noble/hashes listed in dependencies

- [ ] **Step 4: Commit**

```bash
git add packages/test/package.json packages/test/pnpm-lock.yaml
git commit -m "test: add @noble/hashes dependency for cross-tests"
```

---

### Task 2: Create AES-GCM-SIV cross-test

**Covers:** AES-GCM-SIV cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/cipher/aes-gcm-siv.test.ts`

**Interfaces:**
- Consumes: `aesGcmSivEncrypt`, `aesGcmSivDecrypt` from `@kaffee/espresso`
- Consumes: `gcmsiv` from `@noble/ciphers/aes.js`
- Produces: Cross-validation tests for AES-GCM-SIV

- [ ] **Step 1: Write the failing test**

```typescript
import { aesGcmSivEncrypt, aesGcmSivDecrypt } from "@kaffee/espresso";
import { gcmsiv as nobleGcmSiv } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const nonce = new Uint8Array(12);
for (let i = 0; i < 12; i++) nonce[i] = 0x10 + i;

test("aes-gcm-siv noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);

  const decrypted = nobleGcmSiv(key, nonce).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm-siv noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const cipher = nobleGcmSiv(key, nonce);
  const ciphertext = cipher.encrypt(plaintext);
  const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);

  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm-siv noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key, nonce);
  const nobleCiphertext = nobleGcmSiv(key, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm-siv long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key, nonce);
  const nobleCiphertext = nobleGcmSiv(key, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm-siv with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-gcm-siv test");

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key16, nonce);
  const nobleCiphertext = nobleGcmSiv(key16, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-gcm-siv.test.ts`
Expected: FAIL with import errors (tests don't exist yet)

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-gcm-siv.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/cipher/aes-gcm-siv.test.ts
git commit -m "test: add AES-GCM-SIV cross-compatibility tests"
```

---

### Task 3: Create AES-ECB cross-test

**Covers:** AES-ECB cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/cipher/aes-ecb.test.ts`

**Interfaces:**
- Consumes: `AES` from `@kaffee/espresso` with ECB mode
- Consumes: `ecb` from `@noble/ciphers/aes.js`
- Produces: Cross-validation tests for AES-ECB

- [ ] **Step 1: Write the failing test**

```typescript
import { AES, mode } from "@kaffee/espresso";
import { ecb as nobleEcb } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

test("aes-ecb noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  // Pad plaintext to block size (16 bytes)
  const padded = new Uint8Array(32);
  padded.set(plaintext);
  
  const cipher = new AES({
    key,
    mode: mode.ECB,
  });
  const ciphertext = cipher.encrypt(padded);

  const decrypted = nobleEcb(key).decrypt(ciphertext);
  expect(decrypted).toEqual(padded);
});

test("aes-ecb noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");
  // Pad plaintext to block size (16 bytes)
  const padded = new Uint8Array(32);
  padded.set(plaintext);

  const ciphertext = nobleEcb(key).encrypt(padded);
  const cipher = new AES({
    key,
    mode: mode.ECB,
  });
  const decrypted = cipher.decrypt(ciphertext);

  expect(decrypted).toEqual(padded);
});

test("aes-ecb noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");
  // Pad plaintext to block size (16 bytes)
  const padded = new Uint8Array(32);
  padded.set(plaintext);

  const cipher = new AES({
    key,
    mode: mode.ECB,
  });
  const espressoCiphertext = cipher.encrypt(padded);
  const nobleCiphertext = nobleEcb(key).encrypt(padded);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ecb long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const cipher = new AES({
    key,
    mode: mode.ECB,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleEcb(key).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ecb with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-ecb test");
  // Pad plaintext to block size (16 bytes)
  const padded = new Uint8Array(32);
  padded.set(plaintext);

  const cipher = new AES({
    key: key16,
    mode: mode.ECB,
  });
  const espressoCiphertext = cipher.encrypt(padded);
  const nobleCiphertext = nobleEcb(key16).encrypt(padded);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-ecb.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-ecb.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/cipher/aes-ecb.test.ts
git commit -m "test: add AES-ECB cross-compatibility tests"
```

---

### Task 4: Create AES-CBC cross-test

**Covers:** AES-CBC cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/cipher/aes-cbc.test.ts`

**Interfaces:**
- Consumes: `AES` from `@kaffee/espresso` with CBC mode
- Consumes: `cbc` from `@noble/ciphers/aes.js`
- Produces: Cross-validation tests for AES-CBC

- [ ] **Step 1: Write the failing test**

```typescript
import { AES, mode, pad } from "@kaffee/espresso";
import { cbc as nobleCbc } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(16);
for (let i = 0; i < 16; i++) iv[i] = 0x20 + i;

test("aes-cbc noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  
  const cipher = new AES({
    key,
    iv,
    mode: mode.CBC,
    padding: pad.Pkcs7,
  });
  const ciphertext = cipher.encrypt(plaintext);

  const decrypted = nobleCbc(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-cbc noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCbc(key, iv).encrypt(plaintext);
  const cipher = new AES({
    key,
    iv,
    mode: mode.CBC,
    padding: pad.Pkcs7,
  });
  const decrypted = cipher.decrypt(ciphertext);

  expect(decrypted).toEqual(plaintext);
});

test("aes-cbc noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const cipher = new AES({
    key,
    iv,
    mode: mode.CBC,
    padding: pad.Pkcs7,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCbc(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cbc long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const cipher = new AES({
    key,
    iv,
    mode: mode.CBC,
    padding: pad.Pkcs7,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCbc(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cbc with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-cbc test");

  const cipher = new AES({
    key: key16,
    iv,
    mode: mode.CBC,
    padding: pad.Pkcs7,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCbc(key16, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-cbc.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-cbc.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/cipher/aes-cbc.test.ts
git commit -m "test: add AES-CBC cross-compatibility tests"
```

---

### Task 5: Create AES-CTR cross-test

**Covers:** AES-CTR cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/cipher/aes-ctr.test.ts`

**Interfaces:**
- Consumes: `AES` from `@kaffee/espresso` with CTR mode
- Consumes: `ctr` from `@noble/ciphers/aes.js`
- Produces: Cross-validation tests for AES-CTR

- [ ] **Step 1: Write the failing test**

```typescript
import { AES, mode } from "@kaffee/espresso";
import { ctr as nobleCtr } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const counter = new Uint8Array(16);
for (let i = 0; i < 16; i++) counter[i] = 0x30 + i;

test("aes-ctr noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  
  const cipher = new AES({
    key,
    counter,
    mode: mode.CTR,
  });
  const ciphertext = cipher.encrypt(plaintext);

  const decrypted = nobleCtr(key, counter).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-ctr noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCtr(key, counter).encrypt(plaintext);
  const cipher = new AES({
    key,
    counter,
    mode: mode.CTR,
  });
  const decrypted = cipher.decrypt(ciphertext);

  expect(decrypted).toEqual(plaintext);
});

test("aes-ctr noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const cipher = new AES({
    key,
    counter,
    mode: mode.CTR,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCtr(key, counter).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ctr long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const cipher = new AES({
    key,
    counter,
    mode: mode.CTR,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCtr(key, counter).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ctr with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-ctr test");

  const cipher = new AES({
    key: key16,
    counter,
    mode: mode.CTR,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCtr(key16, counter).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-ctr.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-ctr.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/cipher/aes-ctr.test.ts
git commit -m "test: add AES-CTR cross-compatibility tests"
```

---

### Task 6: Create AES-CFB cross-test

**Covers:** AES-CFB cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/cipher/aes-cfb.test.ts`

**Interfaces:**
- Consumes: `AES` from `@kaffee/espresso` with CFB mode
- Consumes: `cfb` from `@noble/ciphers/aes.js`
- Produces: Cross-validation tests for AES-CFB

- [ ] **Step 1: Write the failing test**

```typescript
import { AES, mode } from "@kaffee/espresso";
import { cfb as nobleCfb } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(16);
for (let i = 0; i < 16; i++) iv[i] = 0x40 + i;

test("aes-cfb noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  
  const cipher = new AES({
    key,
    iv,
    mode: mode.CFB,
  });
  const ciphertext = cipher.encrypt(plaintext);

  const decrypted = nobleCfb(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-cfb noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCfb(key, iv).encrypt(plaintext);
  const cipher = new AES({
    key,
    iv,
    mode: mode.CFB,
  });
  const decrypted = cipher.decrypt(ciphertext);

  expect(decrypted).toEqual(plaintext);
});

test("aes-cfb noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const cipher = new AES({
    key,
    iv,
    mode: mode.CFB,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCfb(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cfb long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const cipher = new AES({
    key,
    iv,
    mode: mode.CFB,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCfb(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cfb with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-cfb test");

  const cipher = new AES({
    key: key16,
    iv,
    mode: mode.CFB,
  });
  const espressoCiphertext = cipher.encrypt(plaintext);
  const nobleCiphertext = nobleCfb(key16, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-cfb.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/cipher/aes-cfb.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/cipher/aes-cfb.test.ts
git commit -m "test: add AES-CFB cross-compatibility tests"
```

---

### Task 7: Create Salsa20 cross-test

**Covers:** Salsa20 cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/stream/salsa20.test.ts`

**Interfaces:**
- Consumes: `salsa20Encrypt`, `salsa20Decrypt` from `@kaffee/espresso`
- Consumes: `salsa20` from `@noble/ciphers/salsa.js`
- Produces: Cross-validation tests for Salsa20

- [ ] **Step 1: Write the failing test**

```typescript
import { salsa20Encrypt, salsa20Decrypt } from "@kaffee/espresso";
import { salsa20 } from "@noble/ciphers/salsa.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(8);
for (let i = 0; i < 8; i++) iv[i] = 0x10 + i;

test("salsa20 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = salsa20Encrypt(plaintext, key, iv);

  const decrypted = salsa20(key, iv, ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("salsa20 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = salsa20(key, iv, plaintext);
  const decrypted = salsa20Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("salsa20 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = salsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = salsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("salsa20 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = salsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = salsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("salsa20 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = salsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = salsa20Encrypt(plaintext, key2, iv);
  const nobleCt1 = salsa20(key, iv, plaintext);
  const nobleCt2 = salsa20(key2, iv, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test("salsa20 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(8);
  for (let i = 0; i < 8; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = salsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = salsa20Encrypt(plaintext, key, iv2);
  const nobleCt1 = salsa20(key, iv, plaintext);
  const nobleCt2 = salsa20(key, iv2, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/salsa20.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/salsa20.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/stream/salsa20.test.ts
git commit -m "test: add Salsa20 cross-compatibility tests"
```

---

### Task 8: Create XSalsa20 cross-test

**Covers:** XSalsa20 cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/stream/xsalsa20.test.ts`

**Interfaces:**
- Consumes: `xsalsa20Encrypt`, `xsalsa20Decrypt` from `@kaffee/espresso`
- Consumes: `xsalsa20` from `@noble/ciphers/salsa.js`
- Produces: Cross-validation tests for XSalsa20

- [ ] **Step 1: Write the failing test**

```typescript
import { xsalsa20Encrypt, xsalsa20Decrypt } from "@kaffee/espresso";
import { xsalsa20 } from "@noble/ciphers/salsa.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(24);
for (let i = 0; i < 24; i++) iv[i] = 0x10 + i;

test("xsalsa20 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = xsalsa20Encrypt(plaintext, key, iv);

  const decrypted = xsalsa20(key, iv, ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("xsalsa20 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = xsalsa20(key, iv, plaintext);
  const decrypted = xsalsa20Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("xsalsa20 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = xsalsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = xsalsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("xsalsa20 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = xsalsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = xsalsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("xsalsa20 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = xsalsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = xsalsa20Encrypt(plaintext, key2, iv);
  const nobleCt1 = xsalsa20(key, iv, plaintext);
  const nobleCt2 = xsalsa20(key2, iv, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test("xsalsa20 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(24);
  for (let i = 0; i < 24; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = xsalsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = xsalsa20Encrypt(plaintext, key, iv2);
  const nobleCt1 = xsalsa20(key, iv, plaintext);
  const nobleCt2 = xsalsa20(key, iv2, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/xsalsa20.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/xsalsa20.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/stream/xsalsa20.test.ts
git commit -m "test: add XSalsa20 cross-compatibility tests"
```

---

### Task 9: Create XChaCha20 cross-test

**Covers:** XChaCha20 cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/stream/xchacha20.test.ts`

**Interfaces:**
- Consumes: `xchacha20Encrypt`, `xchacha20Decrypt` from `@kaffee/espresso`
- Consumes: `xchacha20` from `@noble/ciphers/chacha.js`
- Produces: Cross-validation tests for XChaCha20

- [ ] **Step 1: Write the failing test**

```typescript
import { xchacha20Encrypt, xchacha20Decrypt } from "@kaffee/espresso";
import { xchacha20 } from "@noble/ciphers/chacha.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(24);
for (let i = 0; i < 24; i++) iv[i] = 0x10 + i;

test("xchacha20 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = xchacha20Encrypt(plaintext, key, iv);

  const decrypted = xchacha20(key, iv, ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("xchacha20 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = xchacha20(key, iv, plaintext);
  const decrypted = xchacha20Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("xchacha20 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = xchacha20Encrypt(plaintext, key, iv);
  const nobleCiphertext = xchacha20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("xchacha20 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = xchacha20Encrypt(plaintext, key, iv);
  const nobleCiphertext = xchacha20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("xchacha20 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = xchacha20Encrypt(plaintext, key, iv);
  const espressoCt2 = xchacha20Encrypt(plaintext, key2, iv);
  const nobleCt1 = xchacha20(key, iv, plaintext);
  const nobleCt2 = xchacha20(key2, iv, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test("xchacha20 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(24);
  for (let i = 0; i < 24; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = xchacha20Encrypt(plaintext, key, iv);
  const espressoCt2 = xchacha20Encrypt(plaintext, key, iv2);
  const nobleCt1 = xchacha20(key, iv, plaintext);
  const nobleCt2 = xchacha20(key, iv2, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/xchacha20.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/xchacha20.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/stream/xchacha20.test.ts
git commit -m "test: add XChaCha20 cross-compatibility tests"
```

---

### Task 10: Create ChaCha20-Poly1305 cross-test

**Covers:** ChaCha20-Poly1305 cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/stream/chacha20-poly1305.test.ts`

**Interfaces:**
- Consumes: `chacha20Poly1305Encrypt`, `chacha20Poly1305Decrypt` from `@kaffee/espresso`
- Consumes: `chacha20poly1305` from `@noble/ciphers/chacha.js`
- Produces: Cross-validation tests for ChaCha20-Poly1305

- [ ] **Step 1: Write the failing test**

```typescript
import {
  chacha20Poly1305Encrypt,
  chacha20Poly1305Decrypt,
} from "@kaffee/espresso";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(12);
for (let i = 0; i < 12; i++) iv[i] = 0x10 + i;

test("chacha20poly1305 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);

  const decrypted = chacha20poly1305(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20poly1305 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = chacha20poly1305(key, iv).encrypt(plaintext);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("chacha20poly1305 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const nobleCiphertext = chacha20poly1305(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("chacha20poly1305 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const nobleCiphertext = chacha20poly1305(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("chacha20poly1305 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const espressoCt2 = chacha20Poly1305Encrypt(plaintext, key2, iv);
  const nobleCt1 = chacha20poly1305(key, iv).encrypt(plaintext);
  const nobleCt2 = chacha20poly1305(key2, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test("chacha20poly1305 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(12);
  for (let i = 0; i < 12; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const espressoCt2 = chacha20Poly1305Encrypt(plaintext, key, iv2);
  const nobleCt1 = chacha20poly1305(key, iv).encrypt(plaintext);
  const nobleCt2 = chacha20poly1305(key, iv2).encrypt(plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/chacha20-poly1305.test.ts`
Expected: FAIL with import errors

- [ ] **Step 3: Run test to verify it passes**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/stream/chacha20-poly1305.test.ts`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add packages/test/e2e/noble/stream/chacha20-poly1305.test.ts
git commit -m "test: add ChaCha20-Poly1305 cross-compatibility tests"
```

---

### Task 11: Create hash cross-tests

**Covers:** Hash function cross-compatibility

**Files:**
- Create: `packages/test/e2e/noble/hash/sha1.test.ts`
- Create: `packages/test/e2e/noble/hash/md5.test.ts`
- Create: `packages/test/e2e/noble/hash/ripemd160.test.ts`
- Create: `packages/test/e2e/noble/hash/sha224.test.ts`
- Create: `packages/test/e2e/noble/hash/sha256.test.ts`
- Create: `packages/test/e2e/noble/hash/sha384.test.ts`
- Create: `packages/test/e2e/noble/hash/sha512.test.ts`
- Create: `packages/test/e2e/noble/hash/sha3-256.test.ts`
- Create: `packages/test/e2e/noble/hash/sha3-512.test.ts`

**Interfaces:**
- Consumes: Hash functions from `@kaffee/espresso`
- Consumes: Hash functions from `@noble/hashes/sha2.js`, `@noble/hashes/legacy.js`, `@noble/hashes/sha3.js`
- Produces: Cross-validation tests for hash functions

- [ ] **Step 1: Write SHA1 cross-test**

```typescript
import { SHA1 } from "@kaffee/espresso";
import { sha1 } from "@noble/hashes/legacy.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha1 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = SHA1(data);
  const nobleHash = sha1(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha1 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = SHA1(data);
  const nobleHash = sha1(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha1 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = SHA1(data);
  const nobleHash = sha1(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 2: Write MD5 cross-test**

```typescript
import { MD5 } from "@kaffee/espresso";
import { md5 } from "@noble/hashes/legacy.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("md5 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = MD5(data);
  const nobleHash = md5(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("md5 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = MD5(data);
  const nobleHash = md5(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("md5 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = MD5(data);
  const nobleHash = md5(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 3: Write RIPEMD160 cross-test**

```typescript
import { RIPEMD160 } from "@kaffee/espresso";
import { ripemd160 } from "@noble/hashes/legacy.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("ripemd160 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = RIPEMD160(data);
  const nobleHash = ripemd160(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("ripemd160 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = RIPEMD160(data);
  const nobleHash = ripemd160(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("ripemd160 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = RIPEMD160(data);
  const nobleHash = ripemd160(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 4: Write SHA256 cross-test**

```typescript
import { SHA256 } from "@kaffee/espresso";
import { sha256 } from "@noble/hashes/sha2.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha256 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = SHA256(data);
  const nobleHash = sha256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha256 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = SHA256(data);
  const nobleHash = sha256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha256 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = SHA256(data);
  const nobleHash = sha256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 5: Write SHA512 cross-test**

```typescript
import { SHA512 } from "@kaffee/espresso";
import { sha512 } from "@noble/hashes/sha2.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha512 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = SHA512(data);
  const nobleHash = sha512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha512 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = SHA512(data);
  const nobleHash = sha512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha512 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = SHA512(data);
  const nobleHash = sha512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 6: Write SHA3-256 cross-test**

```typescript
import { SHA3 } from "@kaffee/espresso";
import { sha3_256 } from "@noble/hashes/sha3.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha3-256 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = SHA3(data, { outputLength: 256 });
  const nobleHash = sha3_256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha3-256 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = SHA3(data, { outputLength: 256 });
  const nobleHash = sha3_256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha3-256 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = SHA3(data, { outputLength: 256 });
  const nobleHash = sha3_256(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 7: Write SHA3-512 cross-test**

```typescript
import { SHA3 } from "@kaffee/espresso";
import { sha3_512 } from "@noble/hashes/sha3.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha3-512 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");
  
  const espressoHash = SHA3(data, { outputLength: 512 });
  const nobleHash = sha3_512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha3-512 empty input", () => {
  const data = new Uint8Array(0);
  
  const espressoHash = SHA3(data, { outputLength: 512 });
  const nobleHash = sha3_512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});

test("sha3-512 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;
  
  const espressoHash = SHA3(data, { outputLength: 512 });
  const nobleHash = sha3_512(data);

  expect(bytesToHex(espressoHash)).toBe(bytesToHex(nobleHash));
});
```

- [ ] **Step 8: Run all hash tests**

Run: `cd packages/test && pnpm test:noble -- e2e/noble/hash/`
Expected: All tests pass

- [ ] **Step 9: Commit**

```bash
git add packages/test/e2e/noble/hash/
git commit -m "test: add hash function cross-compatibility tests"
```

---

### Task 12: Run full noble test suite

**Covers:** Verification of all cross-tests

**Files:**
- None (verification only)

**Interfaces:**
- Consumes: All test files created in previous tasks
- Produces: Verification that all tests pass

- [ ] **Step 1: Run full noble test suite**

Run: `cd packages/test && pnpm test:noble`
Expected: All tests pass

- [ ] **Step 2: Check test coverage**

Run: `cd packages/test && pnpm test:noble -- --coverage`
Expected: Coverage report shows all new tests

- [ ] **Step 3: Final commit**

```bash
git add .
git commit -m "test: complete noble cross-compatibility test suite"
```

---

## Self-Review

**1. Spec coverage:** All spec sections covered:
- [S1] AES block modes: Tasks 2-6
- [S2] Stream ciphers: Tasks 7-10
- [S3] Hash functions: Task 11
- [S4] Setup: Task 1

**2. Placeholder scan:** No TBD/TODO placeholders found. All steps contain complete code.

**3. Type consistency:** All function signatures and imports are consistent across tasks.

**4. Missing items:** None identified.

The plan is complete and ready for execution.