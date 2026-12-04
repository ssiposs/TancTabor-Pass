/*
 * app/pass/page.tsx — Tánctábor-Pass 1. folyamat: Jelentkezés és aláírt QR belépő kiadása.
 *
 * A jelentkező kitölti az űrlapot (név, születési év, csoport, megjegyzés). A szerver minden
 * mezőt külön nonce-szal és AAD-dal (ChaCha20-Poly1305) titkosítva ment el az adatbázisba,
 * majd visszaad egy Ed25519-cel aláírt belépőt. Az oldal QR-kódként jeleníti meg a belépőt,
 * és megmutatja a dekódolt JSON tartalmat is, igazolva, hogy személyes adat nincs a QR-ban.
 */
"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import QRCode from "qrcode";
import {
  registerTancPass,
  TancPassRegisterResponse,
  b64UrlToBytes,
} from "@/lib/tancpass";

const GROUPS = ["Kezdő", "Középhaladó", "Haladó", "Gyerek", "Népzene (hegedű)", "Népzene (brácsa/bőgő)"];

export default function TancPassRegisterPage() {
  const [name, setName] = useState("");
  const [birthYear, setBirthYear] = useState("2001");
  const [group, setGroup] = useState("Haladó");
  const [notes, setNotes] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ticket, setTicket] = useState<TancPassRegisterResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!ticket) {
      setQrDataUrl(null);
      return;
    }
    QRCode.toDataURL(ticket.token, {
      width: 280,
      margin: 2,
      color: { dark: "#1E4A32", light: "#FFFFFF" },
    }).then(setQrDataUrl).catch(() => {});
  }, [ticket]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const resp = await registerTancPass({
        name,
        birthYear: parseInt(birthYear, 10),
        group,
        notes,
      });
      setTicket(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Hiba történt a jelentkezés során.");
    } finally {
      setSubmitting(false);
    }
  }

  function decodePayloadPreview(token: string): string {
    try {
      const part = token.split(".")[0];
      const json = new TextDecoder().decode(b64UrlToBytes(part));
      return JSON.stringify(JSON.parse(json), null, 2);
    } catch {
      return "";
    }
  }

  return (
    <div style={{ minHeight: "100vh", background: "#FBF7EC", color: "#1A1F1C" }}>
      {/* Fejléc */}
      <header style={{ background: "#1E4A32", color: "#F5EFE3", borderBottom: "3px solid #F2C94C" }}>
        <div style={{ maxWidth: 920, margin: "0 auto", padding: "14px 18px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div>
            <div style={{ fontSize: 11, letterSpacing: "0.18em", textTransform: "uppercase", color: "#F2C94C", fontWeight: 700 }}>
              ALKALMAZOTT KRIPTOGRÁFIA DEMÓ
            </div>
            <div style={{ fontSize: 20, fontWeight: 800 }}>Tánctábor-Pass</div>
          </div>
          <nav style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Link href="/pass" style={{ padding: "6px 12px", borderRadius: 6, background: "#2F6B4A", color: "#fff", fontWeight: 700, fontSize: 13, textDecoration: "none" }}>
              1. Jelentkezés
            </Link>
            <Link href="/pass/kapu" style={{ padding: "6px 12px", borderRadius: 6, background: "rgba(255,255,255,0.1)", color: "#F5EFE3", fontWeight: 600, fontSize: 13, textDecoration: "none" }}>
              2. Kapu (QR)
            </Link>
            <Link href="/pass/admin" style={{ padding: "6px 12px", borderRadius: 6, background: "rgba(255,255,255,0.1)", color: "#F5EFE3", fontWeight: 600, fontSize: 13, textDecoration: "none" }}>
              3. Szervezői széf
            </Link>
          </nav>
        </div>
      </header>

      <main style={{ maxWidth: 720, margin: "0 auto", padding: "28px 18px 60px" }}>
        <div style={{ marginBottom: 20 }}>
          <h1 style={{ fontSize: 26, fontWeight: 800, margin: "0 0 6px", color: "#1E4A32" }}>
            Titkosított tábori jelentkezés
          </h1>
          <p style={{ margin: 0, fontSize: 14, color: "#6B6B63", lineHeight: 1.5 }}>
            Minden mező külön véletlen nonce-szal és társított adattal (ChaCha20-Poly1305 AEAD) kerül
            az adatbázisba. A kiadott belépő QR-kód Ed25519 aláírást kap, és <strong>nem tartalmaz személyes adatot</strong>.
          </p>
        </div>

        {!ticket ? (
          <form onSubmit={handleSubmit} style={{ background: "#fff", border: "1px solid #E6DFCE", borderRadius: 10, padding: 24, boxShadow: "0 4px 16px rgba(0,0,0,0.04)" }}>
            <div style={{ marginBottom: 14 }}>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em", color: "#6B6B63", marginBottom: 5 }}>
                Teljes név (kitalált tesztadat) *
              </label>
              <input
                required
                value={name}
                onChange={e => setName(e.target.value)}
                placeholder="pl. Minta Eszter"
                style={{ width: "100%", padding: "10px 12px", border: "1.5px solid #E6DFCE", borderRadius: 6, fontSize: 15 }}
              />
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14, marginBottom: 14 }}>
              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em", color: "#6B6B63", marginBottom: 5 }}>
                  Születési év *
                </label>
                <input
                  required
                  type="number"
                  min={1920}
                  max={2026}
                  value={birthYear}
                  onChange={e => setBirthYear(e.target.value)}
                  style={{ width: "100%", padding: "10px 12px", border: "1.5px solid #E6DFCE", borderRadius: 6, fontSize: 15 }}
                />
              </div>

              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em", color: "#6B6B63", marginBottom: 5 }}>
                  Csoport *
                </label>
                <select
                  value={group}
                  onChange={e => setGroup(e.target.value)}
                  style={{ width: "100%", padding: "10px 12px", border: "1.5px solid #E6DFCE", borderRadius: 6, fontSize: 15, background: "#fff" }}
                >
                  {GROUPS.map(g => <option key={g} value={g}>{g}</option>)}
                </select>
              </div>
            </div>

            <div style={{ marginBottom: 18 }}>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em", color: "#6B6B63", marginBottom: 5 }}>
                Megjegyzés (pl. allergia, szállásigény — érzékeny adat)
              </label>
              <textarea
                rows={3}
                value={notes}
                onChange={e => setNotes(e.target.value)}
                placeholder="pl. Gluténmentes étkezés, saját sátor"
                style={{ width: "100%", padding: "10px 12px", border: "1.5px solid #E6DFCE", borderRadius: 6, fontSize: 14 }}
              />
            </div>

            {error && (
              <div style={{ padding: "10px 14px", background: "#FEF2F2", border: "1px solid #FCA5A5", color: "#991B1B", borderRadius: 6, fontSize: 13, marginBottom: 14 }}>
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              style={{
                width: "100%", padding: "12px 18px", background: "#2F6B4A", color: "#fff",
                border: "none", borderRadius: 6, fontWeight: 800, fontSize: 14, letterSpacing: "0.08em",
                textTransform: "uppercase", cursor: submitting ? "wait" : "pointer",
              }}
            >
              {submitting ? "Titkosítás és aláírás folyamatban…" : "Jelentkezés titkosítva & QR belépő kiadása"}
            </button>
          </form>
        ) : (
          <div style={{ background: "#fff", border: "2px solid #2F6B4A", borderRadius: 10, padding: 24 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10, marginBottom: 16 }}>
              <div>
                <div style={{ fontSize: 11, fontWeight: 800, letterSpacing: "0.14em", textTransform: "uppercase", color: "#2F6B4A" }}>
                  ✓ TITKOSÍTVA MENTVE · ED25519 ALÁÍRVA
                </div>
                <h2 style={{ margin: "2px 0 0", fontSize: 22, fontWeight: 800 }}>Tánctábor Belépő</h2>
              </div>
              <button
                onClick={() => { setTicket(null); setName(""); setNotes(""); }}
                style={{ padding: "7px 14px", borderRadius: 6, border: "1px solid #E6DFCE", background: "#F5EFE3", fontWeight: 700, fontSize: 12, cursor: "pointer" }}
              >
                + Új jelentkezés
              </button>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "minmax(220px, 280px) 1fr", gap: 20, alignItems: "start" }}>
              <div style={{ textAlign: "center", background: "#F5EFE3", padding: 14, borderRadius: 8 }}>
                {qrDataUrl && (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img src={qrDataUrl} alt="Aláírt belépő QR-kód" style={{ width: "100%", maxWidth: 250, height: "auto", borderRadius: 6, background: "#fff" }} />
                )}
                <div style={{ marginTop: 8, fontSize: 12, fontWeight: 700, color: "#1E4A32" }}>
                  Csoport: {ticket.group}
                </div>
                <div style={{ fontSize: 11, color: "#6B6B63" }}>
                  Belépő ID: {ticket.ticketId}
                </div>
              </div>

              <div>
                <div style={{ fontSize: 12, fontWeight: 700, textTransform: "uppercase", color: "#6B6B63", marginBottom: 6 }}>
                  A QR-kód dekódolt tartalma (nincs benne név vagy megjegyzés!)
                </div>
                <pre style={{ background: "#1A1F1C", color: "#F2C94C", padding: 12, borderRadius: 6, fontSize: 12, overflowX: "auto", margin: "0 0 12px" }}>
                  {decodePayloadPreview(ticket.token)}
                </pre>

                <div style={{ fontSize: 12, fontWeight: 700, textTransform: "uppercase", color: "#6B6B63", marginBottom: 4 }}>
                  Aláírt token (`base64url(json).base64url(Ed25519)`)
                </div>
                <textarea
                  readOnly
                  rows={3}
                  value={ticket.token}
                  style={{ width: "100%", fontFamily: "monospace", fontSize: 11, padding: 8, border: "1px solid #E6DFCE", borderRadius: 6, background: "#FBF7EC", marginBottom: 10 }}
                />

                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button
                    onClick={() => { navigator.clipboard.writeText(ticket.token); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
                    style={{ padding: "8px 14px", borderRadius: 6, background: "#2F6B4A", color: "#fff", border: "none", fontWeight: 700, fontSize: 12, cursor: "pointer" }}
                  >
                    {copied ? "✓ Másolva!" : "Token másolása (Kapu demóhoz)"}
                  </button>
                  <Link
                    href={`/pass/kapu?token=${encodeURIComponent(ticket.token)}`}
                    style={{ padding: "8px 14px", borderRadius: 6, background: "#F2C94C", color: "#1A1F1C", fontWeight: 800, fontSize: 12, textDecoration: "none" }}
                  >
                    Megnyitás a Kapuban →
                  </Link>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
