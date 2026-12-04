/*
 * app/pass/admin/page.tsx — Tánctábor-Pass 2. folyamat: Szervezői széf és nyers DB nézet.
 *
 * Két nézetet kínál a laborbemutatóhoz:
 * 1) „Szervezői széf feloldása” — Argon2id jelszóval feloldja a szervező X25519 privát kulcsát,
 *    visszafejti a rekordkulcsokat (ECDH + HKDF-SHA256) és a mezőket (ChaCha20-Poly1305 + AAD).
 * 2) „Nyers adatbázis (kiszivárgott DB)” — igazolja, hogy egyetlen név vagy megjegyzés sem olvasható.
 */
"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  fetchRawEncryptedDb,
  unlockOrganizerVault,
  EncryptedDbRow,
  DecryptedRegistration,
} from "@/lib/tancpass";

export default function TancPassAdminPage() {
  const [rawRows, setRawRows] = useState<EncryptedDbRow[]>([]);
  const [password, setPassword] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decrypted, setDecrypted] = useState<DecryptedRegistration[] | null>(null);
  const [showRaw, setShowRaw] = useState(true);

  function refreshRaw() {
    fetchRawEncryptedDb().then(setRawRows).catch(() => {});
  }

  useEffect(() => {
    refreshRaw();
  }, []);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setUnlocking(true);
    try {
      const resp = await unlockOrganizerVault(password);
      setDecrypted(resp.registrations);
      setShowRaw(false);
    } catch (err) {
      setDecrypted(null);
      setError(err instanceof Error ? err.message : "Feloldás sikertelen.");
    } finally {
      setUnlocking(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", background: "#FBF7EC", color: "#1A1F1C" }}>
      <header style={{ background: "#1E4A32", color: "#F5EFE3", borderBottom: "3px solid #F2C94C" }}>
        <div style={{ maxWidth: 980, margin: "0 auto", padding: "14px 18px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div>
            <div style={{ fontSize: 11, letterSpacing: "0.18em", textTransform: "uppercase", color: "#F2C94C", fontWeight: 700 }}>
              ALKALMAZOTT KRIPTOGRÁFIA DEMÓ
            </div>
            <div style={{ fontSize: 20, fontWeight: 800 }}>Tánctábor-Pass</div>
          </div>
          <nav style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Link href="/pass" style={{ padding: "6px 12px", borderRadius: 6, background: "rgba(255,255,255,0.1)", color: "#F5EFE3", fontWeight: 600, fontSize: 13, textDecoration: "none" }}>
              1. Jelentkezés
            </Link>
            <Link href="/pass/kapu" style={{ padding: "6px 12px", borderRadius: 6, background: "rgba(255,255,255,0.1)", color: "#F5EFE3", fontWeight: 600, fontSize: 13, textDecoration: "none" }}>
              2. Kapu (QR)
            </Link>
            <Link href="/pass/admin" style={{ padding: "6px 12px", borderRadius: 6, background: "#2F6B4A", color: "#fff", fontWeight: 700, fontSize: 13, textDecoration: "none" }}>
              3. Szervezői széf
            </Link>
          </nav>
        </div>
      </header>

      <main style={{ maxWidth: 980, margin: "0 auto", padding: "28px 18px 60px" }}>
        <h1 style={{ fontSize: 26, fontWeight: 800, margin: "0 0 6px", color: "#1E4A32" }}>
          Szervezői széf (Argon2id + X25519 visszafejtés)
        </h1>
        <p style={{ margin: "0 0 20px", fontSize: 14, color: "#6B6B63" }}>
          A jelszó <strong>1. sóval (Argon2id)</strong> hitelesíti a szervezőt, majd <strong>2. sóval (Argon2id)</strong> feloldja a titkosított X25519 privát kulcsot, és visszafejti a jelentkezők listáját.
        </p>

        {/* Jelszó űrlap */}
        <form onSubmit={handleUnlock} style={{ background: "#fff", border: "1px solid #E6DFCE", borderRadius: 10, padding: 18, marginBottom: 22, display: "flex", gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <div style={{ flex: 1, minWidth: 220 }}>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", color: "#6B6B63", marginBottom: 5 }}>
              Szervezői jelszó (demó alapértelmezett: <code>TaborTitok2027!</code>)
            </label>
            <input
              type="password"
              required
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="Írd be a szervezői jelszót…"
              style={{ width: "100%", padding: "10px 12px", border: "1.5px solid #E6DFCE", borderRadius: 6, fontSize: 15 }}
            />
          </div>
          <button
            type="submit"
            disabled={unlocking}
            style={{ padding: "11px 20px", borderRadius: 6, background: "#2F6B4A", color: "#fff", border: "none", fontWeight: 800, fontSize: 13, cursor: unlocking ? "wait" : "pointer" }}
          >
            {unlocking ? "Kulcs feloldása…" : "🔓 Széf feloldása és visszafejtés"}
          </button>
          {decrypted && (
            <button
              type="button"
              onClick={() => { setDecrypted(null); setPassword(""); setShowRaw(true); }}
              style={{ padding: "11px 14px", borderRadius: 6, background: "#F5EFE3", color: "#1A1F1C", border: "1px solid #E6DFCE", fontWeight: 700, fontSize: 13, cursor: "pointer" }}
            >
              🔒 Lezárás
            </button>
          )}
        </form>

        {error && (
          <div style={{ padding: "12px 16px", background: "#FEF2F2", border: "2px solid #EF4444", color: "#991B1B", borderRadius: 8, fontSize: 14, fontWeight: 600, marginBottom: 20 }}>
            ❌ {error}
          </div>
        )}

        {/* Visszafejtett lista */}
        {decrypted && (
          <div style={{ background: "#fff", border: "2px solid #2F6B4A", borderRadius: 10, overflow: "hidden", marginBottom: 24 }}>
            <div style={{ background: "#ECFDF5", padding: "12px 18px", borderBottom: "1px solid #A7F3D0", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ color: "#065F46" }}>🔓 Visszafejtett jelentkezők ({decrypted.length} fő)</strong>
              <span style={{ fontSize: 12, color: "#065F46" }}>ChaCha20-Poly1305 AEAD + AAD ellenőrizve</span>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr style={{ background: "#F5EFE3", textAlign: "left" }}>
                    <th style={{ padding: "10px 14px" }}>Rekord ID</th>
                    <th style={{ padding: "10px 14px" }}>Név</th>
                    <th style={{ padding: "10px 14px" }}>Szül. év</th>
                    <th style={{ padding: "10px 14px" }}>Csoport</th>
                    <th style={{ padding: "10px 14px" }}>Megjegyzés</th>
                    <th style={{ padding: "10px 14px" }}>Kapu</th>
                  </tr>
                </thead>
                <tbody>
                  {decrypted.map(r => (
                    <tr key={r.recordId} style={{ borderTop: "1px solid #E6DFCE", background: r.integrityOk ? "#fff" : "#FEF2F2" }}>
                      <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 12 }}>{r.recordId}</td>
                      {r.integrityOk ? (
                        <>
                          <td style={{ padding: "10px 14px", fontWeight: 700 }}>{r.name}</td>
                          <td style={{ padding: "10px 14px" }}>{r.birthYear}</td>
                          <td style={{ padding: "10px 14px" }}>{r.group}</td>
                          <td style={{ padding: "10px 14px", color: "#6B6B63" }}>{r.notes || "—"}</td>
                        </>
                      ) : (
                        <td colSpan={4} style={{ padding: "10px 14px", color: "#991B1B", fontWeight: 700 }}>
                          ⚠️ {r.error}
                        </td>
                      )}
                      <td style={{ padding: "10px 14px" }}>
                        {r.checkedIn
                          ? <span style={{ background: "#ECFDF5", color: "#065F46", padding: "2px 8px", borderRadius: 99, fontSize: 11, fontWeight: 700 }}>✓ Belépett</span>
                          : <span style={{ background: "#F5EFE3", color: "#6B6B63", padding: "2px 8px", borderRadius: 99, fontSize: 11, fontWeight: 700 }}>Még nem</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* 1. jelenet: Nyers titkosított adatbázis */}
        <div style={{ background: "#fff", border: "1px solid #E6DFCE", borderRadius: 10, overflow: "hidden" }}>
          <div
            onClick={() => setShowRaw(s => !s)}
            style={{ background: "#1A1F1C", color: "#F5EFE3", padding: "12px 18px", display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer", gap: 10, flexWrap: "wrap" }}
          >
            <strong>🗄️ 1. jelenet: Nyers adatbázis tartalom (`tancpass_registrations` — {rawRows.length} sor)</strong>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <button
                type="button"
                onClick={e => { e.stopPropagation(); refreshRaw(); }}
                style={{ padding: "4px 10px", borderRadius: 6, background: "rgba(255,255,255,0.12)", color: "#F2C94C", border: "1px solid rgba(242,201,76,0.4)", fontSize: 11, fontWeight: 700, cursor: "pointer" }}
              >
                🔄 Frissítés
              </button>
              <span style={{ fontSize: 12, color: "#F2C94C" }}>{showRaw ? "Elrejtés ▲" : "Megjelenítés ▼"}</span>
            </div>
          </div>
          {showRaw && (
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, fontFamily: "monospace" }}>
                <thead>
                  <tr style={{ background: "#F5EFE3", textAlign: "left" }}>
                    <th style={{ padding: "8px 12px" }}>record_id</th>
                    <th style={{ padding: "8px 12px" }}>wrapped_dek</th>
                    <th style={{ padding: "8px 12px" }}>name_ciphertext</th>
                    <th style={{ padding: "8px 12px" }}>group_ciphertext</th>
                    <th style={{ padding: "8px 12px" }}>notes_ciphertext</th>
                  </tr>
                </thead>
                <tbody>
                  {rawRows.map(row => (
                    <tr key={row.recordId} style={{ borderTop: "1px solid #E6DFCE" }}>
                      <td style={{ padding: "8px 12px" }}>{row.recordId}</td>
                      <td style={{ padding: "8px 12px", color: "#6B6B63" }}>{row.wrappedKeyPreview}</td>
                      <td style={{ padding: "8px 12px", color: "#1E4A32" }}>{row.nameCiphertextPreview}</td>
                      <td style={{ padding: "8px 12px", color: "#1E4A32" }}>{row.groupCiphertextPreview}</td>
                      <td style={{ padding: "8px 12px", color: "#1E4A32" }}>{row.notesCiphertextPreview}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
