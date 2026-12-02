#!/usr/bin/env node
// PROTOTYP (Notstopp V1, Vercel-Deploy-Gate): NICHT installiert, NICHT in Vercel hinterlegt, ohne Wirkung auf irgendeinen Build.
// Zweck: zeigen und testen, dass eine Production-Freigabe unabhaengig von Git per Ed25519-Signatur (ssh-keygen -Y sign) geprueft werden kann, nur mit Node
// (Standardbibliothek: crypto), ohne ssh-keygen und ohne Pakete. Vorgesehener Einsatz (nach gesonderter Freigabe): als "Ignored Build Step" des Vercel-Projekts
// (Einstellung im Vercel-Konto, NICHT im Entwicklungs-Repository), mit dem oeffentlichen Schluessel und der Abruf-Adresse der Freigabeliste im Befehl selbst.
//
// Vercel-Konvention fuer den Ignored Build Step: Exit 1 = bauen, Exit 0 = Build ueberspringen.
// Regel: Vorschau-Builds (VERCEL_ENV != production) werden wie bisher gebaut. Production nur, wenn die signierte Freigabeliste den Commit nennt und noch gilt.
// Fail-closed: jeder Fehler (Abruf, Format, Signatur, Ablauf, anderer Commit) = Production-Build wird UEBERSPRUNGEN (Exit 0), nie ein Build.
//
// Freigabeliste (JSON-Text, signiert wird der exakte Text): {"schema":"ohs-production-freigabe/1","commits":["<sha>"],"gueltig_bis":"2026-12-02T12:00:00Z","nonce":"..."}
// Signatur: Namespace "ohs-production-freigabe", erzeugt mit: ssh-keygen -Y sign -f <privater Schluessel> -n ohs-production-freigabe freigabe.json
"use strict";
const crypto = require("crypto");

const NAMESPACE = "ohs-production-freigabe";

function lesen(buf, pos) {            // SSH-"string": uint32 Laenge + Bytes
  const n = buf.readUInt32BE(pos);
  if (pos + 4 + n > buf.length) throw new Error("Blob zu kurz");
  return [buf.subarray(pos + 4, pos + 4 + n), pos + 4 + n];
}

function pubkeyAusZeile(zeile) {       // "ssh-ed25519 <base64> kommentar" -> 32 Byte Rohschluessel
  const teile = zeile.trim().split(/\s+/);
  if (teile[0] !== "ssh-ed25519") throw new Error("nur ssh-ed25519");
  const blob = Buffer.from(teile[1], "base64");
  let [typ, p] = lesen(blob, 0);
  if (typ.toString() !== "ssh-ed25519") throw new Error("Schluesseltyp");
  const [roh] = lesen(blob, p);
  if (roh.length !== 32) throw new Error("Schluessellaenge");
  return roh;
}

function ed25519Key(roh) {
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), roh]);
  return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
}

// Prueft eine SSHSIG-Signatur ueber `nachricht` (Buffer/String) gegen den erwarteten oeffentlichen Schluessel (Zeile). Wirft bei jedem Mangel.
function signaturPruefen(nachricht, armored, pubkeyZeile, namespace) {
  const m = armored.replace(/\r/g, "").match(/-----BEGIN SSH SIGNATURE-----\n([\s\S]+?)\n-----END SSH SIGNATURE-----/);
  if (!m) throw new Error("keine SSH-Signatur");
  const blob = Buffer.from(m[1].replace(/\s+/g, ""), "base64");
  if (blob.subarray(0, 6).toString() !== "SSHSIG") throw new Error("Magic");
  let p = 6;
  if (blob.readUInt32BE(p) !== 1) throw new Error("Version");
  p += 4;
  let pk, ns, reserved, hashalg, sig;
  [pk, p] = lesen(blob, p); [ns, p] = lesen(blob, p); [reserved, p] = lesen(blob, p); [hashalg, p] = lesen(blob, p); [sig, p] = lesen(blob, p);
  if (ns.toString() !== (namespace || NAMESPACE)) throw new Error("Namespace passt nicht");
  const erwartet = pubkeyAusZeile(pubkeyZeile);
  let [pktyp, q] = lesen(pk, 0); let [pkroh] = lesen(pk, q);
  if (pktyp.toString() !== "ssh-ed25519" || !pkroh.equals(erwartet)) throw new Error("falscher Schluessel");
  const alg = hashalg.toString();
  if (alg !== "sha512" && alg !== "sha256") throw new Error("Hash-Algorithmus");
  const h = crypto.createHash(alg).update(nachricht).digest();
  const lenBuf = (b) => Buffer.concat([Buffer.from([(b.length >>> 24) & 255, (b.length >>> 16) & 255, (b.length >>> 8) & 255, b.length & 255]), b]);
  const signiert = Buffer.concat([Buffer.from("SSHSIG"), lenBuf(ns), lenBuf(reserved), lenBuf(hashalg), lenBuf(h)]);
  let [sigtyp, s2] = lesen(sig, 0); let [sigroh] = lesen(sig, s2);
  if (sigtyp.toString() !== "ssh-ed25519" || sigroh.length !== 64) throw new Error("Signaturformat");
  if (!crypto.verify(null, signiert, ed25519Key(erwartet), sigroh)) throw new Error("Signatur ungueltig");
  return true;
}

// -> { bauen: boolean, grund: string }. holeText(url) liefert Promise<string>.
async function entscheiden(env, cfg, holeText, jetzt) {
  const nicht = (grund) => ({ bauen: false, grund });
  if ((env.VERCEL_ENV || "") !== "production") return { bauen: true, grund: "keine Production (Vorschau-Build wie bisher)" };
  try {
    const sha = (env.VERCEL_GIT_COMMIT_SHA || "").trim().toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(sha)) return nicht("Commit-ID fehlt oder ungueltig");
    const text = await holeText(cfg.freigabeUrl);
    const sigText = await holeText(cfg.signaturUrl);
    signaturPruefen(Buffer.from(text, "utf8"), sigText, cfg.pubkey, cfg.namespace);
    const liste = JSON.parse(text);
    if (liste.schema !== "ohs-production-freigabe/1" || !Array.isArray(liste.commits)) return nicht("Freigabeliste: Schema");
    const bis = Date.parse(liste.gueltig_bis);
    if (!(bis > jetzt.getTime())) return nicht("Freigabe abgelaufen oder ohne Ablaufdatum");
    if (!liste.commits.map((c) => String(c).toLowerCase()).includes(sha)) return nicht("Commit " + sha.slice(0, 12) + " steht nicht in der signierten Freigabe");
    return { bauen: true, grund: "signierte Freigabe gueltig fuer " + sha.slice(0, 12) };
  } catch (e) {
    return nicht("Pruefung fehlgeschlagen (fail-closed): " + e.message);
  }
}

module.exports = { signaturPruefen, entscheiden, pubkeyAusZeile, NAMESPACE };

if (require.main === module) {        // Befehlszeile (Test v2): ohne Argumente gelten die festen Werte unten (Vercel begrenzt den Ignored-Build-Step-Befehl auf 256 Zeichen)
  const R = "https://raw.githubusercontent.com/franzzweimuellerarbeit/ohs-gate-test/gate/";
  const PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8a9Bz6BJguLp+1CM3xbMhQeHThwCRh6JqxqD9GSDlt";
  const [freigabeUrl = R + "liste.json", signaturUrl = R + "liste.json.sig", pubkey = PUB] = process.argv.slice(2);
  const holen = async (u) => { const r = await fetch(u + "?t=" + Date.now()); if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); };
  entscheiden(process.env, { freigabeUrl, signaturUrl, pubkey, namespace: NAMESPACE }, holen, new Date()).then((e) => {
    console.log((e.bauen ? "BAUEN: " : "UEBERSPRINGEN: ") + e.grund);
    process.exit(e.bauen ? 42 : 0);     // v2: 42 = bauen (eindeutiger Code; jeder andere Ausgang inkl. Absturz = ueberspringen). Der Vercel-Befehl bildet 42 auf Exit 1 ab.
  }, () => process.exit(0));
}
