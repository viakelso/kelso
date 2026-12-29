// Lint rules every web package shares (docs/design/22-user-interfaces.md#security-requirements). The strict
// CSP and Trusted Types forbid raw HTML, eval-like calls and runtime styles; these rules catch them in source, and
// apps/admin/scripts/check-build.mjs checks the built bundle again.
const banned = "the strict CSP and Trusted Types forbid it; render with React";

export const securityRules = {
  // With noUncheckedIndexedAccess, `x[i]!` after a bounds check is the clear idiom; the type checker stays strict.
  "@typescript-eslint/no-non-null-assertion": "off",
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  "no-script-url": "error",
  "no-restricted-syntax": [
    "error",
    { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: `dangerouslySetInnerHTML: ${banned}` },
    { selector: "AssignmentExpression[left.property.name=/^(innerHTML|outerHTML|srcdoc)$/]", message: `innerHTML: ${banned}` },
    { selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|parseHTMLUnsafe)$/]", message: `raw HTML parsing: ${banned}` },
    { selector: "CallExpression[callee.property.name=/^(write|writeln)$/][callee.object.name='document']", message: `document.write: ${banned}` },
    { selector: "CallExpression[callee.property.name='createElement'][arguments.0.value=/^(style|script|iframe)$/i]", message: "runtime <style>/<script>/<iframe> elements: style-src and script-src are 'self' only" },
    { selector: "NewExpression[callee.name='CSSStyleSheet']", message: "constructed stylesheets: style-src 'self' only; use the static Tailwind stylesheet" },
    { selector: "JSXOpeningElement[name.name=/^(style|script|link|iframe|object|embed|base|meta)$/]", message: "resource elements in JSX: React hoists <style>/<script>/<link> at runtime, which the CSP forbids" },
    { selector: "JSXAttribute[name.name='style']", message: "inline style attributes: style-src 'self' only; use Tailwind classes" },
    { selector: "JSXAttribute[name.name='href'][value.type='JSXExpressionContainer']", message: "links are never built from data (22 Untrusted text); use a fixed href or the router's Link" },
  ],
};
