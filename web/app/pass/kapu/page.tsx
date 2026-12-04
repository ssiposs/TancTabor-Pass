/*
 * app/pass/kapu/page.tsx — Tánctábor-Pass 3. folyamat: Kapu (Check-in) oldal.
 *
 * A szerver 32 bájtos Ed25519 publikus kulcsát eltárolja localStorage-ban, majd a QR-kód
 * kamerás beolvasása (html5-qrcode) vagy token-beillesztés után BÖNGÉSZŐBEN, INTERNET NÉLKÜL
 * (TweetNaCl) ellenőrzi a digitális aláírást és a lejáratot. Online módban a szerverrel is
 * egyezteti a másodszori beolvasás elutasítását; offline módban helyi listán szűri a duplikátumot.
 * A demó 3. jelenetéhez egy „Csoport átírása (hamisítás)” gomb is segíti a gyors bemutatást.
 */
"use client";

import { useEffect, useRef, useState, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  fetchAndCachePublicKey,
  verifyTicketOffline,
  serverCheckIn,
  getLocalUsedTickets,
  markTicketUsedLocally,
  clearLocalUsedTickets,
  b64UrlToBytes,
  bytesToB64Url,
  TicketPayload,
} from "@/lib/tancpass";

interface ScanResultView {
  kind: "green" | "red" | "amber";
  title: string;
  detail: string;
  mode: "OFFLINE" | "ONLINE";
  payload?: TicketPayload;
}

function KapuInner() {
  const searchParams = useSearchParams();
  const [pubKey, setPubKey] = useState<string | null>(null);
  const [pubKeyError, setPubKeyError] = useState<string | null>(null);
  const [offlineMode, setOfflineMode] = useState(false);
  const [manualToken, setManualToken] = useState(() => searchParams.get("token") ?? "");
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResultView | null>(null);
  const scannerRef = useRef<{ stop: () => Promise<void> } | null>(null);

  useEffect(() => {
    fetchAndCachePublicKey()
      .then(setPubKey)
      .catch(err => setPubKeyError(err instanceof Error ? err.message : "Kulcs hiba"));
  }, []);

  useEffect(() => {
    return () => {
      scannerRef.current?.stop().catch(() => {});
    };
  }, []);

  async function handleVerifyToken(rawToken: string) {
    const token = rawToken.trim();
    if (!token) return;
    if (!pubKey) {
      setResult({
        kind: "red",
        title: "HIÁNYZIK A PUBLIKUS KULCS",
        detail: "Először töltsd be a szerver Ed25519 publikus kulcsát (online egyszer szükséges).",
        mode: "OFFLINE",
      });
      return;
    }

    // 1. Lépés: MINDIG lokális, offline Ed25519 aláírás- és lejárat-ellenőrzés a böngészőben!
    const offlineCheck = verifyTicketOffline(token, pubKey);
    if (!offlineCheck.valid || !offlineCheck.payload) {
      setResult({
        kind: "red",
        title: offlineCheck.status === "EXPIRED" ? "LEJÁRT BELÉPŐ" : "ÉRVÉNYTELEN / HAMIS BELÉPŐ",
        detail: offlineCheck.reason,
        mode: "OFFLINE",
        payload: offlineCheck.payload,
      });
      return;
    }

    const payload = offlineCheck.payload;

    // 2. Lépés: Offline módban kizárólag helyi (localStorage) duplikátum-szűrés
    if (offlineMode) {
      const localUsed = getLocalUsedTickets();
      if (localUsed[payload.ticketId]) {
        setResult({
          kind: "amber",
          title: "MÁR BEOLVASVA (OFFLINE)",
          detail: `Ez a belépő ezen a készüléken már be lett olvasva (${new Date(localUsed[payload.ticketId]).toLocaleTimeString("hu-HU")}).`,
          mode: "OFFLINE",
          payload,
        });
        return;
      }
      markTicketUsedLocally(payload.ticketId);
      setResult({
        kind: "green",
        title: "BELÉPÉS ENGEDÉLYEZVE (OFFLINE)",
        detail: "Ed25519 digitális aláírás rendben — internetkapcsolat nélkül ellenőrizve!",
        mode: "OFFLINE",
        payload,
      });
      return;
    }

    // 3. Lépés: Online módban a szerver nyilvántartásával is szinkronizálunk (több kapu elleni duplikátum-szűrés)
    try {
      const srv = await serverCheckIn(token);
      if (srv.status === "OK") {
        markTicketUsedLocally(payload.ticketId);
        setResult({
          kind: "green",
          title: "BELÉPÉS ENGEDÉLYEZVE",
          detail: srv.message + " (Böngésző Ed25519 + szerver egyszeri használat ellenőrizve.)",
          mode: "ONLINE",
          payload,
        });
      } else if (srv.status === "ALREADY_USED") {
        setResult({
          kind: "amber",
          title: "MÁR BEOLVASVA!",
          detail: srv.message + (srv.checkedInAt ? ` Első beolvasás: ${new Date(srv.checkedInAt).toLocaleTimeString("hu-HU")}` : ""),
          mode: "ONLINE",
          payload,
        });
      } else {
        setResult({
          kind: "red",
          title: srv.status === "EXPIRED" ? "LEJÁRT BELÉPŐ" : "ÉRVÉNYTELEN BELÉPŐ",
          detail: srv.message,
          mode: "ONLINE",
          payload,
        });
      }
    } catch {
      // Ha elment a net, automatikusan visszaesik offline módra!
      const localUsed = getLocalUsedTickets();
      if (localUsed[payload.ticketId]) {
        setResult({
          kind: "amber",
          title: "MÁR BEOLVASVA (OFFLINE FALLBACK)",
          detail: "A szerver nem elérhető, de a helyi lista alapján már be lett olvasva.",
          mode: "OFFLINE",
          payload,
        });
      } else {
        markTicketUsedLocally(payload.ticketId);
        setResult({
          kind: "green",
          title: "BELÉPÉS ENGEDÉLYEZVE (OFFLINE FALLBACK)",
          detail: "A szerver nem elérhető, de az Ed25519 aláírás helyben érvényes!",
          mode: "OFFLINE",
          payload,
        });
      }
    }
  }

  /** Demó segédgomb (3. jelenet): átírja a csoportot a JSON-ban anélkül, hogy az aláírást újra tudná generálni! */
  function tamperGroupInToken() {
    const parts = manualToken.trim().split(".");
    if (parts.length !== 2) return;
    try {
      const json = JSON.parse(new TextDecoder().decode(b64UrlToBytes(parts[0]))) as TicketPayload;
      json.group = json.group === "VIP (HAMIS)" ? "Haladó (HAMIS)" : "VIP (HAMIS)";
      const newPayloadB64 = bytesToB64Url(new TextEncoder().encode(JSON.stringify(json)));
      const tampered = `${newPayloadB64}.${parts[1]}`;
      setManualToken(tampered);
      handleVerifyToken(tampered);
    } catch {}
  }

  async function startCamera() {
    setCameraError(null);
    try {
      const { Html5Qrcode } = await import("html5-qrcode");
      const scanner = new Html5Qrcode("tancpass-qr-reader");
      scannerRef.current = scanner;
      setCameraActive(true);
      await scanner.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: 240, height: 240 } },
        (decodedText) => {
          setManualToken(decodedText);
          handleVerifyToken(decodedText);
          scanner.stop().then(() => setCameraActive(false)).catch(() => {});
        },
        () => {},
      );
    } catch (err) {
      setCameraActive(false);
      setCameraError(err instanceof Error ? err.message : "A kamera nem indítható (használd a kézi token mezőt).");
    }
  }

  async function stopCamera() {
    await scannerRef.current?.stop().catch(() => {});
    setCameraActive(false);
  }

  const bannerColors = {
    green: { bg: "#ECFDF5", border: "#10B981", text: "#065F46" },
    red:   { bg: "#FEF2F2", border: "#EF4444", text: "#991B1B" },
    amber: { bg: "#FFFBEB", border: "#F59E0B", text: "#92400E" },
  };

  return (
    <div style={{ minHeight: "100vh", background: "#FBF7EC", color: "#1A1F1C" }}>
      <header style={{ background: "#1E4A32", color: "#F5EFE3", borderBottom: "3px solid #F2C94C" }}>
        <div style={{ maxWidth: 920, margin: "0 auto", padding: "14px 18px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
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
            <Link href="/pass/kapu" style={{ padding: "6px 12px", borderRadius: 6, background: "#2F6B4A", color: "#fff", fontWeight: 700, fontSize: 13, textDecoration: "none" }}>
              2. Kapu (QR)
            </Link>
            <Link href="/pass/admin" style={{ padding: "6px 12px", borderRadius: 6, background: "rgba(255,255,255,0.1)", color: "#F5EFE3", fontWeight: 600, fontSize: 13, textDecoration: "none" }}>
              3. Szervezői széf
            </Link>
          </nav>
        </div>
      </header>

      <main style={{ maxWidth: 740, margin: "0 auto", padding: "28px 18px 60px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12, marginBottom: 18 }}>
          <div>
            <h1 style={{ fontSize: 26, fontWeight: 800, margin: "0 0 6px", color: "#1E4A32" }}>
              Kapu ellenőrző (Offline Ed25519)
            </h1>
            <p style={{ margin: 0, fontSize: 14, color: "#6B6B63" }}>
              A böngésző a szerver publikus kulcsával, <code>tweetnacl</code> segítségével ellenőrzi a QR-kód aláírását.
            </p>
          </div>
          <label style={{ display: "flex", alignItems: "center", gap: 8, background: "#fff", border: "1px solid #E6DFCE", padding: "8px 12px", borderRadius: 8, fontSize: 13, fontWeight: 700, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={offlineMode}
              onChange={e => setOfflineMode(e.target.checked)}
            />
            Offline mód szimuláció (hálózat nélkül)
          </label>
        </div>

        {/* Publikus kulcs státusz */}
        <div style={{ background: "#F5EFE3", border: "1px solid #E6DFCE", borderRadius: 8, padding: "10px 14px", fontSize: 12, marginBottom: 18, display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
          <div>
            <strong>Ed25519 publikus kulcs (32 bájt, cache-elve):</strong>{" "}
            {pubKey ? <code style={{ color: "#1E4A32" }}>{pubKey}</code> : <span style={{ color: "#991B1B" }}>{pubKeyError || "Betöltés…"}</span>}
          </div>
          <button
            onClick={() => { clearLocalUsedTickets(); setResult(null); }}
            style={{ fontSize: 11, padding: "4px 8px", borderRadius: 4, border: "1px solid #E6DFCE", background: "#fff", cursor: "pointer" }}
          >
            Helyi beolvasás-lista törlése
          </button>
        </div>

        {/* Eredmény kártya */}
        {result && (
          <div style={{
            background: bannerColors[result.kind].bg,
            border: `2px solid ${bannerColors[result.kind].border}`,
            color: bannerColors[result.kind].text,
            borderRadius: 10, padding: 18, marginBottom: 18,
          }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
              <strong style={{ fontSize: 18 }}>{result.kind === "green" ? "✅ " : result.kind === "amber" ? "⚠️ " : "❌ "}{result.title}</strong>
              <span style={{ fontSize: 11, fontWeight: 800, padding: "2px 8px", borderRadius: 99, background: "rgba(0,0,0,0.08)" }}>
                {result.mode}
              </span>
            </div>
            <div style={{ fontSize: 14, marginBottom: result.payload ? 10 : 0 }}>{result.detail}</div>
            {result.payload && (
              <div style={{ fontSize: 12, background: "rgba(255,255,255,0.7)", padding: "8px 10px", borderRadius: 6 }}>
                <strong>Csoport:</strong> {result.payload.group} · <strong>Belépő ID:</strong> <code>{result.payload.ticketId}</code> · <strong>Lejárat:</strong> {new Date(result.payload.expiresAt * 1000).toLocaleDateString("hu-HU")}
              </div>
            )}
          </div>
        )}

        {/* Kamera QR olvasó */}
        <div style={{ background: "#fff", border: "1px solid #E6DFCE", borderRadius: 10, padding: 18, marginBottom: 18 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <strong style={{ fontSize: 14 }}>Kamerás QR-olvasás</strong>
            {!cameraActive ? (
              <button onClick={startCamera} style={{ padding: "7px 14px", borderRadius: 6, background: "#2F6B4A", color: "#fff", border: "none", fontWeight: 700, fontSize: 12, cursor: "pointer" }}>
                📷 Kamera indítása
              </button>
            ) : (
              <button onClick={stopCamera} style={{ padding: "7px 14px", borderRadius: 6, background: "#D83333", color: "#fff", border: "none", fontWeight: 700, fontSize: 12, cursor: "pointer" }}>
                Kamera leállítása
              </button>
            )}
          </div>
          <div id="tancpass-qr-reader" style={{ width: "100%", maxWidth: 360, margin: "0 auto" }} />
          {cameraError && <div style={{ color: "#991B1B", fontSize: 12, marginTop: 8 }}>{cameraError}</div>}
        </div>

        {/* Kézi token ellenőrzés & Hamisítás demó */}
        <div style={{ background: "#fff", border: "1px solid #E6DFCE", borderRadius: 10, padding: 18 }}>
          <label style={{ display: "block", fontSize: 12, fontWeight: 700, textTransform: "uppercase", color: "#6B6B63", marginBottom: 6 }}>
            Belépő token kézi ellenőrzése (demó 3. és 4. jelenethez)
          </label>
          <textarea
            rows={3}
            value={manualToken}
            onChange={e => setManualToken(e.target.value)}
            placeholder="Illeszd be ide az aláírt belépő tokent (base64url(json).base64url(sig))…"
            style={{ width: "100%", fontFamily: "monospace", fontSize: 12, padding: 10, border: "1.5px solid #E6DFCE", borderRadius: 6, marginBottom: 12 }}
          />
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              onClick={() => handleVerifyToken(manualToken)}
              style={{ padding: "10px 18px", borderRadius: 6, background: "#2F6B4A", color: "#fff", border: "none", fontWeight: 800, fontSize: 13, cursor: "pointer" }}
            >
              ✓ Belépő ellenőrzése
            </button>
            <button
              onClick={tamperGroupInToken}
              disabled={!manualToken.includes(".")}
              style={{ padding: "10px 14px", borderRadius: 6, background: "#FEF2F2", color: "#991B1B", border: "1px solid #FCA5A5", fontWeight: 700, fontSize: 12, cursor: "pointer" }}
            >
              🧪 Csoport átírása (3. jelenet: hamisítás)
            </button>
          </div>
        </div>
      </main>
    </div>
  );
}

export default function KapuPage() {
  return (
    <Suspense fallback={<div style={{ padding: 24 }}>Betöltés…</div>}>
      <KapuInner />
    </Suspense>
  );
}
