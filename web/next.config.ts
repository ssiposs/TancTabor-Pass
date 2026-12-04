import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  async rewrites() {
    const internalApi = process.env.INTERNAL_API_URL || "http://localhost:8080";
    return [
      {
        source: "/api/tancpass/:path*",
        destination: `${internalApi}/api/tancpass/:path*`,
      },
    ];
  },
};

export default nextConfig;
