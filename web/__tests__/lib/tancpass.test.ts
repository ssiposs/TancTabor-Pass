/*
 * tancpass.test.ts — Az offline Ed25519 belépő-ellenőrző (TweetNaCl) egységtesztjei.
 *
 * Igazolja, hogy a böngészőben futó `verifyTicketOffline` internetkapcsolat nélkül
 * elfogadja az érvényes Ed25519 aláírást, és elutasítja a módosított csoportnevű
 * vagy lejárt belépőket.
 */
import { describe, it, expect } from "vitest";
import nacl from "tweetnacl";
import { verifyTicketOffline, bytesToB64Url } from "@/lib/tancpass";

function makeSignedToken(payload: object, secretKey: Uint8Array): string {
  const payloadB64 = bytesToB64Url(Uint8Array.from(new TextEncoder().encode(JSON.stringify(payload))));
  const sig = nacl.sign.detached(Uint8Array.from(new TextEncoder().encode(payloadB64)), secretKey);
  return `${payloadB64}.${bytesToB64Url(sig)}`;
}

describe("Tánctábor-Pass offline Ed25519 ellenőrzés", () => {
  const kp = nacl.sign.keyPair();
  const pubB64 = bytesToB64Url(kp.publicKey);
  const now = 1_800_000_000;

  it("elfogadja az érvényes Ed25519 belépőt offline", () => {
    const token = makeSignedToken(
      { ticketId: "tkt-1", recordId: "reg-1", group: "Haladó", expiresAt: now + 3600 },
      kp.secretKey,
    );
    const res = verifyTicketOffline(token, pubB64, now);
    expect(res.valid).toBe(true);
    expect(res.status).toBe("OK");
    expect(res.payload?.group).toBe("Haladó");
  });

  it("elutasítja a módosított csoportnevű (hamisított) belépőt", () => {
    const token = makeSignedToken(
      { ticketId: "tkt-2", recordId: "reg-2", group: "Kezdő", expiresAt: now + 3600 },
      kp.secretKey,
    );
    const [, sigB64] = token.split(".");
    const fakePayloadB64 = bytesToB64Url(
      new TextEncoder().encode(
        JSON.stringify({ ticketId: "tkt-2", recordId: "reg-2", group: "VIP", expiresAt: now + 3600 }),
      ),
    );
    const res = verifyTicketOffline(`${fakePayloadB64}.${sigB64}`, pubB64, now);
    expect(res.valid).toBe(false);
    expect(res.status).toBe("INVALID");
  });

  it("elutasítja a lejárt belépőt", () => {
    const token = makeSignedToken(
      { ticketId: "tkt-3", recordId: "reg-3", group: "Gyerek", expiresAt: now - 10 },
      kp.secretKey,
    );
    const res = verifyTicketOffline(token, pubB64, now);
    expect(res.valid).toBe(false);
    expect(res.status).toBe("EXPIRED");
  });
});
