/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./app/**/*.{js,ts,jsx,tsx}", "./components/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        slate0: "#020617",
        slate1: "#0F172A",
        slate2: "#1E293B",
        stone0: "#E7E5E4",
        amber0: "#F59E0B",
        vermilion: "#DC2626",
        teal0: "#14B8A6",
      },
      fontFamily: {
        display: ["Space Grotesk", "sans-serif"],
        body: ["Inter", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};
