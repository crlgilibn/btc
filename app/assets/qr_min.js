// Minimal zero-dependency QR Code generator (ISO/IEC 18004, Byte mode, ECC-L, versions 1..12 up to 367 bytes)
// Renders crisp dark-on-white QR codes to any HTML5 <canvas> completely offline.
window.renderQrCanvas = function(canvas, text) {
  if (!canvas || !text) return false;
  const bytes = Array.from(new TextEncoder().encode(String(text)));
  // Version capacity table for Byte mode, ECC-L: [ver, totalCodewords, ecPerBlock, blocks]
  const VERS = [
    [1,26,7,1],[2,44,10,1],[3,70,15,1],[4,100,20,1],[5,134,26,1],
    [6,172,18,2],[7,196,20,2],[8,242,24,2],[9,292,30,2],[10,346,18,4],
    [11,404,20,4],[12,466,24,4]
  ];
  let spec = null;
  for (const v of VERS) {
    const dataCw = v[1] - v[2] * v[3];
    const hdrBytes = v[0] < 10 ? 2 : 3;
    if (bytes.length + hdrBytes <= dataCw) { spec = v; break; }
  }
  if (!spec) return false;
  const [ver, totalCw, ecCw, numBlocks] = spec;
  const dataCwTotal = totalCw - ecCw * numBlocks;
  const size = ver * 4 + 17;

  // GF(256) with poly 0x11D
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x = (x << 1) ^ (x & 0x80 ? 0x11D : 0);
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  const gfMul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
  function rsPoly(deg) {
    let p = [1];
    for (let i = 0; i < deg; i++) {
      const next = new Array(p.length + 1).fill(0);
      for (let j = 0; j < p.length; j++) {
        next[j] ^= p[j];
        next[j + 1] ^= gfMul(p[j], EXP[i]);
      }
      p = next;
    }
    return p;
  }
  function rsRemainder(data, ecLen) {
    const gen = rsPoly(ecLen);
    const res = new Uint8Array(ecLen);
    for (const b of data) {
      const factor = b ^ res[0];
      for (let i = 0; i < ecLen - 1; i++) res[i] = res[i + 1];
      res[ecLen - 1] = 0;
      if (factor) for (let i = 0; i < ecLen; i++) res[i] ^= gfMul(gen[i + 1], factor);
    }
    return Array.from(res);
  }

  // Encode bit stream (mode=0100 byte, len=8 or 16 bits, data, terminator, pad bytes)
  const bits = [];
  const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(0b0100, 4);
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = dataCwTotal * 8;
  for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    dataBytes.push(v);
  }
  for (let padIdx = 0; dataBytes.length < dataCwTotal; padIdx++) dataBytes.push(padIdx % 2 === 0 ? 0xEC : 0x11);

  // Split into RS blocks & interleave
  const shortLen = Math.floor(dataCwTotal / numBlocks);
  const longBlocks = dataCwTotal % numBlocks;
  const shortBlocks = numBlocks - longBlocks;
  const dBlocks = [], eBlocks = [];
  let off = 0;
  for (let b = 0; b < numBlocks; b++) {
    const len = shortLen + (b >= shortBlocks ? 1 : 0);
    const db = dataBytes.slice(off, off + len); off += len;
    dBlocks.push(db);
    eBlocks.push(rsRemainder(db, ecCw));
  }
  const codewords = [];
  for (let i = 0; i < shortLen + (longBlocks ? 1 : 0); i++) {
    for (const db of dBlocks) if (i < db.length) codewords.push(db[i]);
  }
  for (let i = 0; i < ecCw; i++) for (const eb of eBlocks) codewords.push(eb[i]);

  // Matrix & function pattern placement
  const mod = Array.from({ length: size }, () => new Int8Array(size)); // 0=unset, 1=white, 2=black
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const setFunc = (r, c, dark) => {
    if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = dark ? 2 : 1; isFunc[r][c] = 1; }
  };
  const drawFinder = (tr, tc) => {
    for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      const dark = (r >= 0 && r <= 6 && c >= 0 && c <= 6) &&
        (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
      setFunc(tr + r, tc + c, dark);
    }
  };
  drawFinder(0, 0); drawFinder(0, size - 7); drawFinder(size - 7, 0);
  // Timing patterns
  for (let i = 8; i < size - 8; i++) { setFunc(6, i, i % 2 === 0); setFunc(i, 6, i % 2 === 0); }
  // Alignment patterns (ver >= 2)
  const ALIGN = [
    [],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58]
  ][ver - 1];
  for (const ar of ALIGN) for (const ac of ALIGN) {
    if (isFunc[ar][ac]) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
      setFunc(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }
  }
  // Reserve format & version info areas
  for (let i = 0; i <= 8; i++) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }
  for (let i = 0; i < 8; i++) { setFunc(8, size - 1 - i, false); setFunc(size - 1 - i, 8, false); }
  setFunc(size - 8, 8, true); // dark module
  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
    const vBits = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3), b = Math.floor(i / 3);
      setFunc(a, b, dark); setFunc(b, a, dark);
    }
  }

  // Place data bits zig-zag + apply Mask 0 ((r + c) % 2 === 0)
  let bitIdx = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? (size - 1 - vert) : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r][c]) continue;
        let dark = false;
        if (bitIdx < codewords.length * 8) {
          dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
          bitIdx++;
        }
        if ((r + c) % 2 === 0) dark = !dark; // Mask 0
        mod[r][c] = dark ? 2 : 1;
      }
    }
  }

  // Write format info for ECC-L (01) + Mask 0 (000) -> data=0b01000=8 -> BCH+XOR(0x5412) = 0x77C4
  const fmtBits = 0x77C4;
  for (let i = 0; i <= 5; i++) setFunc(8, i, ((fmtBits >>> (14 - i)) & 1) !== 0);
  setFunc(8, 7, ((fmtBits >>> 8) & 1) !== 0);
  setFunc(8, 8, ((fmtBits >>> 7) & 1) !== 0);
  setFunc(7, 8, ((fmtBits >>> 6) & 1) !== 0);
  for (let i = 9; i < 15; i++) setFunc(14 - i, 8, ((fmtBits >>> (14 - i)) & 1) !== 0);
  for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, ((fmtBits >>> i) & 1) !== 0);
  for (let i = 8; i < 15; i++) setFunc(size - 15 + i, 8, ((fmtBits >>> i) & 1) !== 0);
  setFunc(size - 8, 8, true);

  // Paint crisp modules with quiet zone = 4
  const quiet = 4, total = size + quiet * 2;
  const px = Math.max(3, Math.floor((canvas.width || 240) / total));
  canvas.width = canvas.height = total * px;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000000";
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (mod[r][c] === 2) ctx.fillRect((c + quiet) * px, (r + quiet) * px, px, px);
    }
  }
  return true;
};
