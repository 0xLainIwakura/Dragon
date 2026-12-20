/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        dragon: {
          bg: "#020810",
          surface: "#071020",
          surface2: "#0d1a30",
          border: "#152540",
          accent: "#3e8ab2",
          accenthi: "#5abffa",
          dim: "#1e3a55",
          green: "#2e9468",
          red: "#b04040",
          amber: "#b88a30",
          purple: "#8a5eb0",
          text: "#c8d4e4",
          muted: "#4a6480",
        },
      },
      fontFamily: {
        mono: ["JetBrains Mono", "Fira Code", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};