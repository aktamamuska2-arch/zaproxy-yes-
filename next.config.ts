import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  distDir:
    process.env.NEXT_DIST_DIR ||
    (process.env.NODE_ENV === "production" ? ".next-build" : ".next"),
  allowedDevOrigins: [
    "*.asia-southeast1.run.app",
    "*.us-central1.run.app",
    "*.europe-west1.run.app",
    "*.run.app",
    "localhost",
    "127.0.0.1",
  ],
  images: {
    remotePatterns: [],
  },
};

export default nextConfig;
