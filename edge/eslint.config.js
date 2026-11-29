import js from "@eslint/js";
import tseslint from "typescript-eslint";

const typed = [...tseslint.configs.strictTypeChecked, ...tseslint.configs.stylisticTypeChecked].map((config) => ({
  ...config,
  files: ["**/*.ts"],
}));

export default tseslint.config(
  { ignores: ["node_modules/", "dist/", ".wrangler/"] },
  js.configs.recommended,
  ...typed,
  {
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    rules: {
      "no-console": "error",
    },
  },
  {
    files: ["scripts/**/*.mjs"],
    languageOptions: {
      globals: { Buffer: "readonly", process: "readonly", URL: "readonly" },
    },
  },
);
