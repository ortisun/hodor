import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules", "test-results", "playwright-report"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  reactHooks.configs.flat.recommended,
  {
    languageOptions: { globals: { ...globals.browser } },
    rules: {
      // Markup is only ever built by React from text. Turning text into
      // markup is what the Content Security Policy forbids as well.
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Text is never turned into markup.",
        },
        {
          selector: "JSXAttribute[name.name='style']",
          message: "No inline styles: the Content Security Policy allows none.",
        },
      ],
      // Every dialog gives the focus back to what opened it
      // (docs/architecture/admin-console.md, "How a screen is built").
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "@astryxdesign/core/Dialog",
              importNames: ["Dialog"],
              message: "Draw a dialog with Dialog of src/parts/Dialog.tsx, which gives the focus back when it closes.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/parts/Dialog.tsx"],
    rules: { "no-restricted-imports": "off" },
  },
  {
    files: ["browser-tests/**", "*.config.ts", "*.config.js"],
    languageOptions: { globals: { ...globals.node } },
  },
);
