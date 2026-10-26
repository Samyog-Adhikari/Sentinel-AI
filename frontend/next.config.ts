import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  transpilePackages: ["@sentinel-ai/shared-schemas"],
};

export default nextConfig;
