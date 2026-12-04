/*
 * tancpass.ts — A Tánctábor-Pass kliensoldali API-hívásai és offline Ed25519 ellenőrzője.
 *
 * Ez a fájl két feladatot lát el:
 * 1) Kommunikál a Spring Boot /api/tancpass végpontokkal (jelentkezés, publikus kulcs, check-in, szervezői széf, nyers DB).
 * 2) A TweetNaCl könyvtár segítségével TELJESEN OFFLINE (internet nélkül) ellenőrzi a belépő
 *    QR-kódok Ed25519 digitális aláírását és lejáratát a böngészőben eltárolt publikus kulccsal.
 */
import nacl from "tweetnacl";

// Relatív útvonal: a Next.js szerver proxyzza a backendre (/api/tancpass/*).
const API_BASE = "";
const PUBKEY_STORAGE_KEY = "tancpass_ed25519_pubkey_b64";
const LOCAL_USED_STORAGE_KEY = "tancpass_local_used_tickets";

// ─── Típusok ───────────────────────────────────────────────────────────────────

export interface TancPassRegisterRequest {
  name: string;
  birthYear: number;
  group: string;
  notes: string;
}

export interface TancPassRegisterResponse {
  recordId: string;
  ticketId: string;
  group: string;
  expiresAt: number;
  token: string;
}

export interface TicketPayload {
  ticketId: string;
  recordId: string;
  group: string;
  expiresAt: number;
}

export interface OfflineVerifyResult {
  valid: boolean;
  status: "OK" | "INVALID" | "EXPIRED" | "ALREADY_USED_LOCAL";
  reason: string;
  payload?: TicketPayload;
}

export interface CheckInResponse {
  status: "OK" | "ALREADY_USED" | "INVALID" | "EXPIRED";
  message: string;
  ticketId?: string;
  recordId?: string;
  group?: string;
  checkedInAt?: string;
}

export interface DecryptedRegistration {
  recordId: string;
  ticketId: string;
  name: string | null;
  birthYear: string | null;
  group: string | null;
  notes: string | null;
  createdAt: string;
  checkedIn: boolean;
  integrityOk: boolean;
  error?: string | null;
}

export interface OrganizerUnlockResponse {
  totalCount: number;
  registrations: DecryptedRegistration[];
}

export interface EncryptedDbRow {
  recordId: string;
  ticketId: string;
  wrappedKeyPreview: string;
  nameCiphertextPreview: string;
  birthYearCiphertextPreview: string;
  groupCiphertextPreview: string;
  notesCiphertextPreview: string;
  createdAt: string;
}

// ─── Base64URL segédfüggvények ─────────────────────────────────────────────────

export function b64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ─── Offline Ed25519 aláírás-ellenőrzés (TweetNaCl) ────────────────────────────

/**
 * Ellenőrzi a `base64url(json).base64url(sig)` formátumú belépőt internet nélkül,
 * kizárólag a böngészőben tárolt 32 bájtos Ed25519 publikus kulcs alapján.
 */
export function verifyTicketOffline(
  token: string,
  publicKeyRawB64: string,
  nowEpochSeconds: number = Math.floor(Date.now() / 1000),
): OfflineVerifyResult {
  const parts = token.trim().split(".");
  if (parts.length !== 2) {
    return { valid: false, status: "INVALID", reason: "Érvénytelen QR belépő formátum." };
  }
  const [payloadB64, sigB64] = parts;
  try {
    const pubKeyBytes = b64UrlToBytes(publicKeyRawB64);
    const sigBytes = b64UrlToBytes(sigB64);
    const msgBytes = Uint8Array.from(new TextEncoder().encode(payloadB64));

    if (pubKeyBytes.length !== 32 || sigBytes.length !== 64) {
      return { valid: false, status: "INVALID", reason: "Érvénytelen kulcs- vagy aláíráshossz." };
    }

    const ok = nacl.sign.detached.verify(msgBytes, sigBytes, pubKeyBytes);
    if (!ok) {
      return {
        valid: false,
        status: "INVALID",
        reason: "HAMIS VAGY MÓDOSÍTOTT BELÉPŐ — az Ed25519 aláírás nem egyezik!",
      };
    }

    const payloadJson = new TextDecoder().decode(b64UrlToBytes(payloadB64));
    const payload = JSON.parse(payloadJson) as TicketPayload;

    if (payload.expiresAt < nowEpochSeconds) {
      return {
        valid: false,
        status: "EXPIRED",
        reason: "A belépő érvényessége lejárt.",
        payload,
      };
    }

    return {
      valid: true,
      status: "OK",
      reason: "Érvényes Ed25519 aláírás (offline ellenőrizve).",
      payload,
    };
  } catch {
    return { valid: false, status: "INVALID", reason: "Sérült belépő adat." };
  }
}

/** Helyi (offline) beolvasott belépők kezelése az eszközön. */
export function getLocalUsedTickets(): Record<string, string> {
  if (typeof window === "undefined") return {};
  try {
    return JSON.parse(localStorage.getItem(LOCAL_USED_STORAGE_KEY) || "{}");
  } catch {
    return {};
  }
}

export function markTicketUsedLocally(ticketId: string): void {
  if (typeof window === "undefined") return;
  const used = getLocalUsedTickets();
  used[ticketId] = new Date().toISOString();
  localStorage.setItem(LOCAL_USED_STORAGE_KEY, JSON.stringify(used));
}

export function clearLocalUsedTickets(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(LOCAL_USED_STORAGE_KEY);
}

// ─── REST API hívások ──────────────────────────────────────────────────────────

export async function fetchAndCachePublicKey(): Promise<string> {
  try {
    const res = await fetch(`${API_BASE}/api/tancpass/public-key`);
    if (!res.ok) throw new Error("Nem sikerült lekérni a publikus kulcsot");
    const data = (await res.json()) as { publicKeyRawB64: string };
    if (typeof window !== "undefined") {
      localStorage.setItem(PUBKEY_STORAGE_KEY, data.publicKeyRawB64);
    }
    return data.publicKeyRawB64;
  } catch {
    if (typeof window !== "undefined") {
      const cached = localStorage.getItem(PUBKEY_STORAGE_KEY);
      if (cached) return cached;
    }
    throw new Error("Nincs elérhető Ed25519 publikus kulcs (sem online, sem cache-ben).");
  }
}

export async function registerTancPass(req: TancPassRegisterRequest): Promise<TancPassRegisterResponse> {
  const res = await fetch(`${API_BASE}/api/tancpass/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || "Jelentkezés sikertelen");
  }
  return res.json();
}

export async function serverCheckIn(token: string): Promise<CheckInResponse> {
  const res = await fetch(`${API_BASE}/api/tancpass/checkin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  if (!res.ok) throw new Error("Szerver hiba a check-in során");
  return res.json();
}

export async function unlockOrganizerVault(password: string): Promise<OrganizerUnlockResponse> {
  const res = await fetch(`${API_BASE}/api/tancpass/admin/unlock`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password }),
  });
  if (res.status === 401) throw new Error("Hibás szervezői jelszó — a privát kulcs nem oldható fel (Argon2id).");
  if (!res.ok) throw new Error("Nem sikerült feloldani a szervezői széfet.");
  return res.json();
}

export async function fetchRawEncryptedDb(): Promise<EncryptedDbRow[]> {
  const res = await fetch(`${API_BASE}/api/tancpass/raw-db`);
  if (!res.ok) throw new Error("Nem sikerült betölteni a nyers adatbázist.");
  return res.json();
}
