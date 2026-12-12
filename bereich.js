window.ctlEntschluesseln = async function (code, sprache) {
  const enc = new TextEncoder();
  const sha = async (alg, b) => new Uint8Array(await crypto.subtle.digest(alg, b));
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const datei = hex(await sha("SHA-256", enc.encode("ctl-datei|" + sprache + "|" + code))).slice(0, 32);
  const r = await fetch("/p/" + datei + ".txt", {cache: "no-store"});
  if (!r.ok) return null;
  const roh = Uint8Array.from(atob((await r.text()).trim()), c => c.charCodeAt(0));
  const nonce = roh.slice(0, 16), marke = roh.slice(roh.length - 32), daten = roh.slice(16, roh.length - 32);
  const schl = await sha("SHA-256", enc.encode("ctl-key|" + code));
  const mac = await crypto.subtle.importKey("raw", await sha("SHA-256", enc.encode("ctl-mac|" + code)),
                                            {name: "HMAC", hash: "SHA-256"}, false, ["verify"]);
  const geprueft = new Uint8Array(16 + daten.length); geprueft.set(nonce, 0); geprueft.set(daten, 16);
  if (!(await crypto.subtle.verify("HMAC", mac, marke, geprueft))) return null;
  const bloecke = Math.ceil(daten.length / 64), aus = new Uint8Array(daten.length);
  for (let s = 0; s < bloecke; s += 256) {
    const jobs = [];
    for (let i = s; i < Math.min(bloecke, s + 256); i++) {
      const b = new Uint8Array(32 + 16 + 8); b.set(schl, 0); b.set(nonce, 32);
      new DataView(b.buffer).setUint32(52, i);
      jobs.push(sha("SHA-512", b).then(k => { const o = i * 64;
        for (let j = 0; j < 64 && o + j < daten.length; j++) aus[o + j] = daten[o + j] ^ k[j]; }));
    }
    await Promise.all(jobs);
  }
  return new TextDecoder().decode(aus);
};
