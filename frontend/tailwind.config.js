/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        cyber: {
          canvas: "#07111f",
          panel: "#0c1929",
          elevated: "#122238",
          border: "#1d3048",
          muted: "#8292a8",
          cyan: "#39c6d8",
          teal: "#22b8a8",
        },
      },
    },
  },
  plugins: [],
};
