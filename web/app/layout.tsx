import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Tánctábor-Pass — Kriptográfia Demó",
  description:
    "Hibrid mezőtitkosítás (ChaCha20-Poly1305 + X25519 + HKDF-SHA256), offline Ed25519 QR-belépő ellenőrzés és Argon2id szervezői kulcsszéf.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="hu">
      <body>{children}</body>
    </html>
  );
}
