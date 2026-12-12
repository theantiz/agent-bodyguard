import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#101518",
        panel: "#191f23",
        field: "#12181b",
        line: "#303b40",
        muted: "#a6b4ba",
        mint: "#a6f3d0",
        amber: "#ffd491",
        coral: "#ffada7",
      },
    },
  },
  plugins: [],
} satisfies Config;
