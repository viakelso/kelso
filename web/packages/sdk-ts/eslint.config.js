import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

import { securityRules } from "../../eslint.shared.js";

export default tseslint.config(
  { ignores: ["src/gen", "node_modules"] },
  {
    files: ["**/*.{ts,js}"],
    extends: [js.configs.recommended, ...tseslint.configs.strict],
    languageOptions: { ecmaVersion: 2022, globals: { ...globals.browser, ...globals.node } },
    rules: securityRules,
  },
);
