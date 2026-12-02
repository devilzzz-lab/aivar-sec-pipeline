// Trusted ESLint config for security scanning. Never loaded from the code under test.
import security from "eslint-plugin-security";
import tsParser from "@typescript-eslint/parser";
import react from "eslint-plugin-react";

const securityRules = Object.fromEntries(
  Object.keys(security.rules).map((r) => [`security/${r}`, "warn"]),
);
const reactSecurity = {
  "react/no-danger": "error",
  "react/no-danger-with-children": "error",
  "react/jsx-no-script-url": "error",
  "react/jsx-no-target-blank": "error",
  "react/no-find-dom-node": "warn",
};
const coreSecurity = {
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  "no-script-url": "error",
};

export default [
  { ignores: ["**/node_modules/**", "**/dist/**", "**/build/**", "**/cdk.out/**", "**/*.min.js"] },
  {
    files: ["**/*.{js,jsx,mjs,cjs}"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: { security, react },
    settings: { react: { version: "18.0" } },
    rules: { ...securityRules, ...reactSecurity, ...coreSecurity },
  },
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    languageOptions: {
      parser: tsParser,
      parserOptions: { ecmaFeatures: { jsx: true }, sourceType: "module" },
    },
    plugins: { security, react },
    settings: { react: { version: "18.0" } },
    rules: { ...securityRules, ...reactSecurity, ...coreSecurity },
  },
];
